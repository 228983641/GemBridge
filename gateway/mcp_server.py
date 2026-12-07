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
import inspect
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qs, urlencode, urlparse

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from starlette.routing import Route

SUPPORTED_MCP_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_MCP_VERSION = SUPPORTED_MCP_VERSIONS[0]
MCP_SERVER_NAME = "gembridge"
log = logging.getLogger("gembridge.mcp")
try:
    from . import __version__ as _PKG_VERSION
except ImportError:
    try:
        from gateway import __version__ as _PKG_VERSION
    except ImportError:
        _PKG_VERSION = "0.7.0"
MCP_SERVER_VERSION = str(_PKG_VERSION or "0.7.0")

OAUTH_ACCESS_TTL_S = 86400  # 24 hours
OAUTH_REFRESH_TTL_S = 30 * 86400  # 30 days
OAUTH_REFRESH_GRACE_S = 10.0  # 10s multi-tab refresh rotation grace window
OAUTH_ROTATED_REPLAY_RETENTION_S = 86400.0  # keep rotated rows 24h for family replay detection
OAUTH_CODE_TTL_S = 300  # 5 minutes
OAUTH_CSRF_TTL_S = 600  # 10 minutes
OAUTH_PAIRING_TTL_S = 120  # 2 minutes
MAX_ACTIVE_PAIRING_CODES = 5
PAIRING_CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
_PAIRING_CODE_RE = re.compile(r"^[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{8}$")
MAX_OAUTH_CLIENTS = 200
MAX_OAUTH_TOKENS = 500
MAX_DCR_PER_IP_5M = 20
MAX_FORM_BODY_BYTES = 32 * 1024
SSE_MAX_GLOBAL_STREAMS = 8
SSE_MAX_SESSION_STREAMS = 2
SSE_PING_INTERVAL_S = 15.0

_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]]{1,253}$")
_SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SAFE_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]{1,31}$")
_FORBIDDEN_REDIRECT_SCHEMES = frozenset(
    {
        "javascript",
        "data",
        "vbscript",
        "file",
        "blob",
        "about",
        "ms-msdt",
        "search-ms",
        "smb",
        "ftp",
        "ftps",
        "sftp",
        "cmd",
        "shell",
        "rlogin",
        "telnet",
        "ldap",
        "ldaps",
        "mailto",
        "tel",
        "sms",
        "ws",
        "wss",
        "gopher",
        "jar",
        "ms-officecmd",
        "ms-word",
        "ms-excel",
        "ms-powerpoint",
        "mhtml",
    }
)


def _sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def _pkce_s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _validate_redirect_uri(uri: str) -> bool:
    if not isinstance(uri, str):
        return False
    s = uri.strip()
    if not s or len(s) > 512 or any(ord(ch) < 32 or ord(ch) == 127 or ch in (" ", "\\") for ch in s):
        return False
    parsed = urlparse(s)
    if parsed.fragment:
        return False
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        return False
    scheme = (parsed.scheme or "").lower()
    if not scheme or scheme in _FORBIDDEN_REDIRECT_SCHEMES or not _SAFE_SCHEME_RE.match(scheme):
        return False
    if scheme == "https":
        try:
            _ = parsed.port
        except ValueError:
            return False
        return bool(parsed.hostname)
    if scheme == "http":
        try:
            _ = parsed.port
        except ValueError:
            return False
        host = (parsed.hostname or "").lower()
        return host in ("localhost", "127.0.0.1", "::1")
    # Native app custom schemes (e.g., vscode://, cursor://)
    return bool(parsed.netloc or parsed.path)


class OAuthStore:
    """SQLite-backed OAuth 2.1 store (hashed codes/tokens, bound to gateway token fingerprint)."""

    def __init__(
        self,
        db_path: Path,
        api_token: str,
        *,
        refresh_grace_sec: float = OAUTH_REFRESH_GRACE_S,
    ) -> None:
        self.db_path = db_path
        self.api_token_fp = _sha256_hex(api_token)
        self.refresh_grace_sec = max(0.0, float(refresh_grace_sec))
        self._lock = threading.Lock()
        self._dcr_hits: dict[str, collections.deque[float]] = {}
        # In-memory bounded grace cache: old_refresh_hash -> (expires_at, client_id, api_token_fp, family_id, token_resp)
        self._grace_cache: dict[str, tuple[float, str, str, str, dict[str, Any]]] = {}
        self._on_revoke_callbacks: list[Callable[[], Any]] = []
        self._init_db()

    def add_on_revoke_callback(self, cb: Callable[[], Any]) -> None:
        if not callable(cb):
            return
        with self._lock:
            if cb not in self._on_revoke_callbacks:
                self._on_revoke_callbacks.append(cb)

    def _fire_on_revoke(self) -> None:
        with self._lock:
            cbs = list(self._on_revoke_callbacks)
        for cb in cbs:
            try:
                cb()
            except Exception:
                pass

    def set_api_token(self, api_token: str) -> None:
        with self._lock:
            self.api_token_fp = _sha256_hex(api_token)
            self._grace_cache.clear()
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM pairing_codes")
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
        self._fire_on_revoke()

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
                    refresh_expires_at REAL NOT NULL,
                    rotated_at REAL NOT NULL DEFAULT 0,
                    family_id TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS pairing_codes (
                    code_hash TEXT PRIMARY KEY,
                    expires_at INTEGER NOT NULL
                );
                """
            )
            cols = {row[1] for row in conn.execute("PRAGMA table_info(oauth_csrf)").fetchall()}
            if "binding_hash" not in cols:
                conn.execute("ALTER TABLE oauth_csrf ADD COLUMN binding_hash TEXT NOT NULL DEFAULT ''")
            tcols = {row[1] for row in conn.execute("PRAGMA table_info(oauth_tokens)").fetchall()}
            if "rotated_at" not in tcols:
                conn.execute("ALTER TABLE oauth_tokens ADD COLUMN rotated_at REAL NOT NULL DEFAULT 0")
            if "family_id" not in tcols:
                conn.execute("ALTER TABLE oauth_tokens ADD COLUMN family_id TEXT NOT NULL DEFAULT ''")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_oauth_tokens_family ON oauth_tokens(family_id)")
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

    def create_pairing_code(self, ttl_sec: int = OAUTH_PAIRING_TTL_S) -> dict[str, Any]:
        ttl = max(1, min(600, int(ttl_sec)))
        raw_chars = "".join(secrets.choice(PAIRING_CODE_ALPHABET) for _ in range(8))
        formatted = f"{raw_chars[:4]}-{raw_chars[4:]}"
        now = time.time()
        expires_at = int(math.ceil(now + ttl))
        code_hash = _sha256_hex(raw_chars)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM pairing_codes WHERE expires_at < ?", (now,))
                conn.execute(
                    "INSERT OR REPLACE INTO pairing_codes (code_hash, expires_at) VALUES (?, ?)",
                    (code_hash, expires_at),
                )
                conn.execute(
                    """
                    DELETE FROM pairing_codes
                    WHERE code_hash NOT IN (
                        SELECT code_hash FROM pairing_codes ORDER BY expires_at DESC, rowid DESC LIMIT ?
                    )
                    """,
                    (MAX_ACTIVE_PAIRING_CODES,),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
        return {"code": formatted, "expires_at": expires_at, "ttl_sec": ttl}

    def consume_pairing_code(self, raw: str) -> bool:
        if not isinstance(raw, str):
            return False
        cleaned = re.sub(r"[\s\-]+", "", raw).upper()
        if not _PAIRING_CODE_RE.match(cleaned):
            return False
        now = time.time()
        code_hash = _sha256_hex(cleaned)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT expires_at FROM pairing_codes WHERE code_hash = ?",
                    (code_hash,),
                ).fetchone()
                conn.execute("DELETE FROM pairing_codes WHERE code_hash = ? OR expires_at < ?", (code_hash, now))
                conn.commit()
                if not row:
                    return False
                return float(row["expires_at"]) >= now
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def create_csrf(self, client_id: str, redirect_uri: str = "", code_challenge: str = "") -> str:
        raw = secrets.token_urlsafe(24)
        now = time.time()
        binding_hash = _sha256_hex(f"{client_id}\n{redirect_uri}\n{code_challenge}")
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM oauth_csrf WHERE expires_at < ?", (now,))
                conn.execute(
                    "INSERT INTO oauth_csrf (csrf_hash, client_id, binding_hash, expires_at) VALUES (?,?,?,?)",
                    (_sha256_hex(raw), client_id, binding_hash, now + OAUTH_CSRF_TTL_S),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
        return raw

    def consume_csrf(self, raw: str, client_id: str, redirect_uri: str = "", code_challenge: str = "") -> bool:
        if not raw or not client_id:
            return False
        now = time.time()
        h = _sha256_hex(raw)
        expected_binding = _sha256_hex(f"{client_id}\n{redirect_uri}\n{code_challenge}")
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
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
            except Exception:
                conn.rollback()
                raise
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
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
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
            except Exception:
                conn.rollback()
                raise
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
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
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
                family_id = f"fam_{secrets.token_hex(12)}"
                conn.execute(
                    """
                    INSERT INTO oauth_tokens
                      (access_hash, refresh_hash, client_id, scope, resource, api_token_fp, created_at, access_expires_at, refresh_expires_at, rotated_at, family_id)
                    VALUES (?,?,?,?,?,?,?,?,?,0,?)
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
                        family_id,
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
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def refresh(
        self,
        *,
        refresh_token: str,
        client_id: str = "",
        grace_sec: float | None = None,
    ) -> dict[str, Any] | None:
        if not refresh_token:
            return None
        now = time.time()
        rh = _sha256_hex(refresh_token)
        eff_grace = self.refresh_grace_sec if grace_sec is None else max(0.0, float(grace_sec))
        revoked_family = False

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute("SELECT * FROM oauth_tokens WHERE refresh_hash=?", (rh,)).fetchone()
                if not row:
                    conn.commit()
                    return None
                if float(row["refresh_expires_at"]) < now or row["api_token_fp"] != self.api_token_fp:
                    conn.execute("DELETE FROM oauth_tokens WHERE refresh_hash=?", (rh,))
                    self._grace_cache.pop(rh, None)
                    conn.commit()
                    return None
                # Verify client_id BEFORE modifying or deleting the refresh token
                if client_id and row["client_id"] != client_id:
                    conn.commit()
                    return None

                family_id = str(row["family_id"] or "").strip()
                rotated_at = float(row["rotated_at"] or 0.0)
                if rotated_at > 0.0:
                    if eff_grace > 0.0 and (now - rotated_at) <= eff_grace:
                        cached = self._grace_cache.get(rh)
                        if (
                            cached is not None
                            and cached[0] >= now
                            and cached[1] == str(row["client_id"])
                            and cached[2] == self.api_token_fp
                        ):
                            conn.commit()
                            return dict(cached[4])
                        # Cache miss (e.g. gateway restart within grace window): mint a fresh pair
                        # in the same family without extending the original rotated_at deadline.
                        if not family_id:
                            family_id = f"fam_{secrets.token_hex(12)}"
                            conn.execute("UPDATE oauth_tokens SET family_id=? WHERE refresh_hash=?", (family_id, rh))
                        new_access = f"lagk_at_{secrets.token_hex(32)}"
                        new_refresh = f"lagk_rt_{secrets.token_hex(32)}"
                        conn.execute(
                            """
                            INSERT INTO oauth_tokens
                              (access_hash, refresh_hash, client_id, scope, resource, api_token_fp, created_at, access_expires_at, refresh_expires_at, rotated_at, family_id)
                            VALUES (?,?,?,?,?,?,?,?,?,0,?)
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
                                family_id,
                            ),
                        )
                        result = {
                            "access_token": new_access,
                            "token_type": "Bearer",
                            "expires_in": OAUTH_ACCESS_TTL_S,
                            "refresh_token": new_refresh,
                            "scope": row["scope"] or "mcp:tools",
                        }
                        self._grace_cache[rh] = (
                            rotated_at + eff_grace,
                            str(row["client_id"]),
                            self.api_token_fp,
                            family_id,
                            dict(result),
                        )
                        self._prune_tokens_locked(conn, now)
                        conn.commit()
                        return result

                    # Post-grace refresh token replay detected -> revoke entire token family (OAuth 2.1 §4.3.1)
                    if family_id:
                        conn.execute("DELETE FROM oauth_tokens WHERE family_id=?", (family_id,))
                        for k in [k for k, v in self._grace_cache.items() if v[3] == family_id]:
                            self._grace_cache.pop(k, None)
                    else:
                        conn.execute(
                            "DELETE FROM oauth_tokens WHERE refresh_hash=? OR (client_id=? AND api_token_fp=?)",
                            (rh, row["client_id"], self.api_token_fp),
                        )
                        for k in [k for k, v in self._grace_cache.items() if v[1] == str(row["client_id"]) and v[2] == self.api_token_fp]:
                            self._grace_cache.pop(k, None)
                    self._grace_cache.pop(rh, None)
                    conn.commit()
                    revoked_family = True
                else:
                    if not family_id:
                        family_id = f"fam_{secrets.token_hex(12)}"
                    new_access = f"lagk_at_{secrets.token_hex(32)}"
                    new_refresh = f"lagk_rt_{secrets.token_hex(32)}"
                    conn.execute(
                        """
                        INSERT INTO oauth_tokens
                          (access_hash, refresh_hash, client_id, scope, resource, api_token_fp, created_at, access_expires_at, refresh_expires_at, rotated_at, family_id)
                        VALUES (?,?,?,?,?,?,?,?,?,0,?)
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
                            family_id,
                        ),
                    )
                    result = {
                        "access_token": new_access,
                        "token_type": "Bearer",
                        "expires_in": OAUTH_ACCESS_TTL_S,
                        "refresh_token": new_refresh,
                        "scope": row["scope"] or "mcp:tools",
                    }
                    # Keep rotated row as a replay-detection tombstone with shared family_id
                    conn.execute(
                        "UPDATE oauth_tokens SET rotated_at=?, family_id=? WHERE refresh_hash=?",
                        (now, family_id, rh),
                    )
                    if eff_grace > 0.0:
                        self._grace_cache[rh] = (
                            now + eff_grace,
                            str(row["client_id"]),
                            self.api_token_fp,
                            family_id,
                            dict(result),
                        )
                        if len(self._grace_cache) > 128:
                            stale = [k for k, v in self._grace_cache.items() if v[0] < now]
                            for k in stale:
                                self._grace_cache.pop(k, None)
                    else:
                        self._grace_cache.pop(rh, None)
                    self._prune_tokens_locked(conn, now)
                    conn.commit()
                    return result
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

        if revoked_family:
            self._fire_on_revoke()
        return None

    def verify_access_token(self, token: str) -> bool:
        if not token or not token.startswith("lagk_at_"):
            return False
        now = time.time()
        h = _sha256_hex(token)
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT access_expires_at, api_token_fp, rotated_at FROM oauth_tokens WHERE access_hash=?",
                (h,),
            ).fetchone()
            if not row:
                return False
            rotated_at = float(row["rotated_at"] or 0.0)
            if rotated_at > 0.0 and (self.refresh_grace_sec <= 0.0 or (now - rotated_at) > self.refresh_grace_sec):
                return False
            return float(row["access_expires_at"]) >= now and hmac.compare_digest(
                str(row["api_token_fp"]), self.api_token_fp
            )
        finally:
            conn.close()

    def _prune_tokens_locked(self, conn: sqlite3.Connection, now: float) -> None:
        replay_cutoff = now - max(self.refresh_grace_sec, OAUTH_ROTATED_REPLAY_RETENTION_S)
        conn.execute(
            "DELETE FROM oauth_tokens WHERE refresh_expires_at < ? OR api_token_fp != ? OR (rotated_at > 0 AND rotated_at < ?)",
            (now, self.api_token_fp, replay_cutoff),
        )
        conn.execute(
            """
            DELETE FROM oauth_tokens
            WHERE access_hash NOT IN (
                SELECT access_hash FROM oauth_tokens ORDER BY (rotated_at = 0) DESC, created_at DESC LIMIT ?
            )
            """,
            (MAX_OAUTH_TOKENS,),
        )

    def list_clients_summary(self) -> dict[str, Any]:
        now = time.time()
        conn = self._connect()
        try:
            active_tokens = int(
                conn.execute(
                    "SELECT COUNT(*) FROM oauth_tokens WHERE access_expires_at >= ? AND api_token_fp = ? AND rotated_at = 0",
                    (now, self.api_token_fp),
                ).fetchone()[0]
            )
            rows = conn.execute(
                """
                SELECT c.client_id, c.client_name, c.created_at,
                       (SELECT COUNT(*) FROM oauth_tokens t
                        WHERE t.client_id = c.client_id AND t.access_expires_at >= ? AND t.api_token_fp = ? AND t.rotated_at = 0) AS active_tokens
                FROM oauth_clients c
                ORDER BY active_tokens DESC, c.created_at DESC
                LIMIT 20
                """,
                (now, self.api_token_fp),
            ).fetchall()
            clients = [
                {
                    "client_id": str(r["client_id"]),
                    "client_name": str(r["client_name"]),
                    "active_tokens": int(r["active_tokens"]),
                }
                for r in rows
            ]
            return {"active_tokens": active_tokens, "clients": clients}
        finally:
            conn.close()

    def revoke_all_tokens(self) -> int:
        with self._lock:
            self._grace_cache.clear()
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                cur = conn.execute("DELETE FROM oauth_tokens")
                conn.execute("DELETE FROM oauth_codes")
                conn.execute("DELETE FROM pairing_codes")
                conn.commit()
                deleted = int(cur.rowcount or 0)
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
        self._fire_on_revoke()
        return deleted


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
        "description": "Apply exact surgical text replacements to one existing file (`path` + `edits`) or atomically across multiple files (`files: [{path, edits}]`, up to 20 files with rollback on mid-commit failure) inside the workspace (up to 4 MiB/file, EOL/BOM preserved). Prefer this over files_write for existing files.",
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
            },
            "required": ["tool"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Submit Async Job", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "job_status",
        "description": "Poll live streaming status and redacted stdout/stderr of an asynchronous background job. Set wait_sec (up to 25) to long-poll and wake immediately when the job finishes instead of sleeping in shell_exec; pass stdout_offset/stderr_offset for incremental delta logs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string", "description": "Job ID returned by job_submit."},
                "tail_chars": {"type": "integer", "minimum": 100, "maximum": 32000, "description": "Optional trailing character window for live logs."},
                "wait_sec": {"type": "number", "minimum": 0, "maximum": 25, "default": 0, "description": "Optional long-poll wait in seconds (0..25). Wakes immediately as soon as the job reaches a terminal state."},
                "stdout_offset": {"type": "integer", "minimum": 0, "description": "Optional character offset to fetch only new stdout delta since the previous poll."},
                "stderr_offset": {"type": "integer", "minimum": 0, "description": "Optional character offset to fetch only new stderr delta since the previous poll."},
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


def _render_consent_html(
    *,
    client_name: str,
    redirect_host: str,
    workspace_root: str,
    hidden_fields: dict[str, str],
    error_msg: str = "",
    allow_shell: bool = False,
    read_only: bool = False,
    allow_desktop_handoff: bool = False,
    bind_port: int = 8787,
) -> str:
    hidden_html = "\n".join(
        f'<input type="hidden" name="{html.escape(k, quote=True)}" value="{html.escape(v, quote=True)}">'
        for k, v in hidden_fields.items()
    )
    err_html = f'<div class="err">{html.escape(error_msg)}</div>' if error_msg else ""
    ui_url = f"http://127.0.0.1:{int(bind_port)}/ui"
    tool_cnt = len(
        list_effective_tool_names(
            allow_shell=allow_shell,
            read_only=read_only,
            allow_desktop_handoff=allow_desktop_handoff,
        )
    )
    if read_only:
        profile_badge = f'<span class="badge warn">Read-only · {tool_cnt} tools</span>'
        scope_bullets = (
            "<li><strong>Read-Only Audit Mode (TASK_GATEWAY_READ_ONLY=1):</strong> browse, glob, search, outline, read code &amp; inspect images strictly inside the workspace</li>"
            "<li>Run read-only dev inspections (git status/diff/log, rg, local loopback GET probes)</li>"
            "<li>Zero file writes, zero shell execution, zero desktop GUI control, and automatic .env/.git isolation</li>"
        )
    else:
        profile_badge = (
            f'<span class="badge">Power · {tool_cnt} tools</span>'
            if allow_shell
            else f'<span class="badge">Standard · {tool_cnt} tools</span>'
        )
        shell_bullet = (
            '<li class="warn-li"><strong>Power Mode enabled (TASK_GATEWAY_ALLOW_SHELL=1):</strong> '
            "workspace-jailed shell commands (sync &lt;=30s, async jobs &lt;=600s) and persistent processes with clean env, secret redaction &amp; automatic file snapshots</li>"
            if allow_shell
            else "<li>No arbitrary shell and automatic .env/.git isolation</li>"
        )
        desktop_bullet = (
            '<li class="warn-li"><strong>Desktop Handoff enabled (TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF=1):</strong> '
            "open http(s) URLs or non-executable workspace files locally, show OS notifications, and clipboard handoff</li>"
            if allow_desktop_handoff
            else ("" if allow_shell else "<li>Zero desktop GUI control</li>")
        )
        scope_bullets = (
            "<li>Read, glob, search, outline, inspect images, patch, write, move, and delete files strictly inside the configured workspace</li>"
            "<li>Run allowlisted dev tools (git, tests, build checks, worktrees), live async jobs &amp; loopback HTTP probes</li>"
            + shell_bullet
            + desktop_bullet
        )
    return f"""<!DOCTYPE html>
<html lang="en" translate="no">
<head>
<meta charset="utf-8">
<meta name="google" content="notranslate">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Authorize GemBridge MCP Access</title>
<style>
  :root {{
    --bg: #fafafa;
    --card: #ffffff;
    --subtle: #f4f4f5;
    --border: rgba(9, 9, 11, 0.11);
    --border-strong: rgba(9, 9, 11, 0.20);
    --text: #09090b;
    --text-2: #3f3f46;
    --muted: #71717a;
    --accent: #18181b;
    --accent-fg: #fafafa;
    --accent-hover: #27272a;
    --link: #2563eb;
    --warn-text: #a16207;
    --warn-bg: #fefce8;
    --warn-border: #fde68a;
    --err-bg: #fff1f2;
    --err-border: #fecdd3;
    --err-text: #be123c;
    --mono: "Cascadia Code", "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: "Segoe UI Variable", "Segoe UI", system-ui, -apple-system, sans-serif;
  }}
  @media (prefers-color-scheme: dark) {{
    :root {{
      --bg: #0c0d10;
      --card: #13151a;
      --subtle: #191c22;
      --border: rgba(255, 255, 255, 0.09);
      --border-strong: rgba(255, 255, 255, 0.18);
      --text: #f4f4f5;
      --text-2: #d4d4d8;
      --muted: #8b919e;
      --accent: #f4f4f5;
      --accent-fg: #09090b;
      --accent-hover: #ffffff;
      --link: #60a5fa;
      --warn-text: #fbbf24;
      --warn-bg: rgba(245, 158, 11, 0.12);
      --warn-border: rgba(251, 191, 36, 0.28);
      --err-bg: rgba(244, 63, 94, 0.12);
      --err-border: rgba(251, 113, 133, 0.30);
      --err-text: #fb7185;
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    min-height: 100vh;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px 16px;
    -webkit-font-smoothing: antialiased;
  }}
  .card {{
    width: 100%;
    max-width: 468px;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 24px;
    box-shadow: 0 12px 32px rgba(0, 0, 0, 0.08);
  }}
  .head {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 6px;
  }}
  .brand {{
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: 0.88rem;
    font-weight: 600;
    color: var(--text);
  }}
  .mark {{
    width: 20px;
    height: 20px;
    border-radius: 5px;
    background: var(--accent);
    color: var(--accent-fg);
    display: inline-grid;
    place-items: center;
    font-family: var(--mono);
    font-size: 0.72rem;
    font-weight: 700;
  }}
  .badge {{
    font-family: var(--mono);
    font-size: 0.72rem;
    padding: 2px 7px;
    border-radius: 5px;
    border: 1px solid var(--border);
    background: var(--subtle);
    color: var(--text-2);
  }}
  .badge.warn {{
    background: var(--warn-bg);
    border-color: var(--warn-border);
    color: var(--warn-text);
  }}
  h1 {{
    font-size: 1.15rem;
    font-weight: 650;
    letter-spacing: -0.02em;
    margin: 8px 0 4px;
  }}
  .sub {{
    color: var(--muted);
    font-size: 0.86rem;
    margin: 0 0 14px;
    line-height: 1.45;
  }}
  .meta {{
    background: var(--subtle);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 10px 12px;
    font-size: 0.82rem;
    margin-bottom: 14px;
  }}
  .meta-row {{
    display: flex;
    gap: 8px;
    margin: 3px 0;
    word-break: break-all;
  }}
  .k {{ color: var(--muted); min-width: 72px; flex-shrink: 0; }}
  .v {{ color: var(--text); font-family: var(--mono); }}
  ul {{
    margin: 0 0 16px;
    padding-left: 18px;
    color: var(--text-2);
    font-size: 0.83rem;
    line-height: 1.5;
  }}
  li {{ margin: 4px 0; }}
  .warn-li {{ color: var(--warn-text); }}
  .err {{
    background: var(--err-bg);
    border: 1px solid var(--err-border);
    color: var(--err-text);
    border-radius: 7px;
    padding: 9px 11px;
    font-size: 0.83rem;
    margin-bottom: 14px;
  }}
  label {{
    display: block;
    font-size: 0.83rem;
    font-weight: 550;
    color: var(--text);
    margin-bottom: 6px;
  }}
  .hint {{
    font-size: 0.78rem;
    color: var(--muted);
    margin: 0 0 8px;
    line-height: 1.45;
  }}
  .hint a {{
    color: var(--link);
    text-decoration: none;
  }}
  .hint a:hover {{ text-decoration: underline; }}
  code {{
    font-family: var(--mono);
    font-size: 0.8rem;
    background: var(--subtle);
    padding: 1px 4px;
    border-radius: 4px;
  }}
  input[type=password] {{
    width: 100%;
    padding: 9px 11px;
    border-radius: 7px;
    border: 1px solid var(--border-strong);
    background: var(--bg);
    color: var(--text);
    font-family: var(--mono);
    font-size: 0.88rem;
    margin-bottom: 14px;
  }}
  input[type=password]:focus {{
    outline: 2px solid var(--link);
    outline-offset: 1px;
  }}
  .row {{ display: flex; gap: 8px; }}
  button {{
    flex: 1;
    padding: 9px 14px;
    border-radius: 7px;
    font-family: var(--sans);
    font-weight: 600;
    cursor: pointer;
    font-size: 0.88rem;
    border: 1px solid transparent;
  }}
  .approve {{
    background: var(--accent);
    color: var(--accent-fg);
  }}
  .approve:hover {{ background: var(--accent-hover); }}
  .deny {{
    background: transparent;
    color: var(--text-2);
    border-color: var(--border-strong);
  }}
  .deny:hover {{ background: var(--subtle); }}
</style>
</head>
<body>
  <div class="card">
    <div class="head">
      <div class="brand"><span class="mark">G</span> GemBridge</div>
      {profile_badge}
    </div>
    <h1>Authorize Remote MCP Access</h1>
    <p class="sub">Approve this client to connect to your local GemBridge gateway.</p>
    <div class="meta">
      <div class="meta-row"><span class="k">Client</span><span class="v">{html.escape(client_name)}</span></div>
      <div class="meta-row"><span class="k">Callback</span><span class="v">{html.escape(redirect_host)}</span></div>
      <div class="meta-row"><span class="k">Workspace</span><span class="v">{html.escape(workspace_root)}</span></div>
    </div>
    <ul>
      {scope_bullets}
    </ul>
    {err_html}
    <form method="post" action="/oauth/authorize">
      {hidden_html}
      <label for="gateway_token">One-time Pairing Code (<code>XXXX-XXXX</code>) or Gateway Token</label>
      <p class="hint">Need a code? Open <a href="{html.escape(ui_url, quote=True)}" target="_blank" rel="noopener">{html.escape(ui_url)}</a> to generate a 2-minute pairing code (or copy token), or run <code>gembridge pair</code> / <code>gembridge token</code>.</p>
      <input id="gateway_token" name="gateway_token" type="password" autocomplete="off" required autofocus placeholder="One-time Pairing Code (XXXX-XXXX) or Gateway Token">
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

    def _cors_headers(request: Request, *, allow_methods: str = "GET, POST, DELETE, OPTIONS") -> dict[str, str]:
        origin = (request.headers.get("origin") or "").strip()
        allow_origin = origin if origin and not any(ch in origin for ch in ("\r", "\n")) else "*"
        hdrs = {
            "Access-Control-Allow-Origin": allow_origin,
            "Access-Control-Allow-Methods": allow_methods,
            "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID",
            "Access-Control-Expose-Headers": "Mcp-Session-Id, MCP-Protocol-Version, WWW-Authenticate",
            "Access-Control-Max-Age": "600",
        }
        if allow_origin != "*":
            hdrs["Vary"] = "Origin"
        return hdrs

    def _preflight_handler(allow_methods: str) -> Callable[[Request], Awaitable[Response]]:
        async def _handle_options(request: Request) -> Response:
            hdrs = _cors_headers(request, allow_methods=allow_methods)
            hdrs["Cache-Control"] = "no-store"
            return Response(status_code=204, headers=hdrs)

        return _handle_options

    def _public_base_url(request: Request) -> str:
        peer = request.client.host if request.client else ""
        if trusted_proxy_hops > 0 and peer in ("127.0.0.1", "::1"):
            xf_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip()
            xf_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
            if xf_proto in ("https", "http") and xf_host and _SAFE_HOST_RE.match(xf_host):
                return f"{xf_proto}://{xf_host}"
        cfg_url = str(_runtime_state().get("public_url") or "").strip().rstrip("/")
        if cfg_url.startswith(("https://", "http://")) and "YOUR-HOST" not in cfg_url:
            return cfg_url
        host = (request.headers.get("host") or f"127.0.0.1:{bind_port}").strip()
        if not _SAFE_HOST_RE.match(host):
            host = f"127.0.0.1:{bind_port}"
        scheme = request.url.scheme if request.url.scheme in ("http", "https") else "http"
        return f"{scheme}://{host}"

    def _no_store_json(
        payload: dict[str, Any],
        status_code: int = 200,
        headers: dict[str, str] | None = None,
        *,
        request: Request | None = None,
        allow_methods: str = "GET, POST, DELETE, OPTIONS",
    ) -> JSONResponse:
        h: dict[str, str] = {"Cache-Control": "no-store", "Pragma": "no-cache"}
        if request is not None:
            h.update(_cors_headers(request, allow_methods=allow_methods))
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
            },
            request=request,
            allow_methods="GET, OPTIONS",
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
            },
            request=request,
            allow_methods="GET, OPTIONS",
        )

    async def handle_oauth_register(request: Request) -> JSONResponse:
        ip = client_ip(request)
        if not oauth_store.allow_dcr(ip):
            audit_event(ip, "POST", "/oauth/register", 429, {"reason": "dcr_rate_limited"})
            return _no_store_json(
                {"error": "invalid_request", "error_description": "Too many client registrations"},
                status_code=429,
                request=request,
                allow_methods="POST, OPTIONS",
            )
        try:
            raw = await _read_bounded_bytes(request, MAX_FORM_BODY_BYTES)
            body = json.loads(raw.decode("utf-8"))
            if not isinstance(body, dict):
                return _no_store_json(
                    {"error": "invalid_client_metadata", "error_description": "JSON object required"},
                    status_code=400,
                    request=request,
                    allow_methods="POST, OPTIONS",
                )
        except Exception as exc:
            return _no_store_json(
                {"error": "invalid_client_metadata", "error_description": str(exc)},
                status_code=400,
                request=request,
                allow_methods="POST, OPTIONS",
            )

        uris = body.get("redirect_uris")
        if not isinstance(uris, list) or not uris or len(uris) > 10:
            return _no_store_json(
                {"error": "invalid_redirect_uri", "error_description": "redirect_uris must be a non-empty list (max 10)"},
                status_code=400,
                request=request,
                allow_methods="POST, OPTIONS",
            )
        clean_uris: list[str] = []
        for u in uris:
            if not _validate_redirect_uri(u):
                return _no_store_json(
                    {"error": "invalid_redirect_uri", "error_description": f"Disallowed redirect_uri: {str(u)[:80]}"},
                    status_code=400,
                    request=request,
                    allow_methods="POST, OPTIONS",
                )
            clean_uris.append(u.strip())

        client_name = str(body.get("client_name") or "Remote MCP Client").strip() or "Remote MCP Client"
        reg = await asyncio.to_thread(oauth_store.register_client, client_name, clean_uris)
        audit_event(ip, "POST", "/oauth/register", 201, {"client_id": reg["client_id"], "client_name": reg["client_name"]})
        return _no_store_json(reg, status_code=201, request=request, allow_methods="POST, OPTIONS")

    async def _validate_authorize_params(params: dict[str, str]) -> tuple[dict[str, Any] | None, str]:
        response_type = params.get("response_type", "")
        client_id = params.get("client_id", "")
        redirect_uri = params.get("redirect_uri", "")
        code_challenge = params.get("code_challenge", "")
        code_challenge_method = params.get("code_challenge_method", "")
        if response_type != "code":
            return None, "Only response_type=code is supported."
        client = await asyncio.to_thread(oauth_store.get_client, client_id)
        if not client:
            return None, "Unknown client_id (register first via POST /oauth/register)."
        if redirect_uri not in client["redirect_uris"]:
            return None, "redirect_uri does not match registered client."
        if code_challenge_method != "S256" or not (43 <= len(code_challenge) <= 128):
            return None, "PKCE S256 code_challenge is mandatory."
        return client, ""

    def _redirect_display_host(uri: str) -> str:
        parsed = urlparse(uri)
        scheme = (parsed.scheme or "").lower()
        if scheme in ("http", "https") and parsed.hostname:
            try:
                port = parsed.port
            except ValueError:
                port = None
            return f"{parsed.hostname}:{port}" if port else parsed.hostname
        return parsed.netloc or uri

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

    def _workspace_display_label(state: dict[str, Any] | None = None) -> str:
        st = state if state is not None else _runtime_state()
        ws = st["workspace_root"]
        name = ws.name.strip() if isinstance(ws, Path) else Path(str(ws)).name.strip()
        return f".../{name}" if name else "configured-workspace"

    async def handle_oauth_authorize_get(request: Request) -> Response:
        ip = client_ip(request)
        qp = {k: v for k, v in request.query_params.items()}
        client, err = await _validate_authorize_params(qp)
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
        rhost = _redirect_display_host(qp["redirect_uri"])
        st = _runtime_state()
        page = _render_consent_html(
            client_name=client["client_name"],
            redirect_host=rhost,
            workspace_root=_workspace_display_label(st),
            hidden_fields=hidden,
            allow_shell=bool(st["allow_shell"]),
            read_only=bool(st["read_only"]),
            allow_desktop_handoff=bool(st.get("allow_desktop_handoff", False)),
            bind_port=bind_port,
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

        client, err = await _validate_authorize_params(form)
        if err or client is None:
            audit_event(ip, "POST", "/oauth/authorize", 400, {"reason": "bad_params", "error": err})
            return _no_store_json({"error": "invalid_request", "error_description": err}, status_code=400)

        redirect_uri = form["redirect_uri"]
        state = form.get("state", "")
        rhost = _redirect_display_host(redirect_uri)
        st = _runtime_state()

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
                workspace_root=_workspace_display_label(st),
                hidden_fields=hidden,
                error_msg="Authorization session was expired or refreshed. Enter a fresh Pairing Code or TASK_GATEWAY_TOKEN and click Approve Access again.",
                allow_shell=bool(st["allow_shell"]),
                read_only=bool(st["read_only"]),
                allow_desktop_handoff=bool(st.get("allow_desktop_handoff", False)),
                bind_port=bind_port,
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
        eff_api_token = api_token() if callable(api_token) else api_token
        auth_method = ""
        if submitted and eff_api_token and hmac.compare_digest(submitted, eff_api_token):
            auth_method = "gateway_token"
        elif submitted:
            pairing_ok = await asyncio.to_thread(oauth_store.consume_pairing_code, submitted)
            if pairing_ok:
                auth_method = "pairing_code"
        if not auth_method:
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
            page = _render_consent_html(
                client_name=client["client_name"],
                redirect_host=rhost,
                workspace_root=_workspace_display_label(st),
                hidden_fields=hidden,
                error_msg="Invalid Pairing Code or TASK_GATEWAY_TOKEN. Generate a fresh 2-minute code in /ui (or run `gembridge pair`), or paste your 64-hex token.",
                allow_shell=bool(st["allow_shell"]),
                read_only=bool(st["read_only"]),
                allow_desktop_handoff=bool(st.get("allow_desktop_handoff", False)),
                bind_port=bind_port,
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
        audit_event(
            ip,
            "POST",
            "/oauth/authorize",
            302,
            {"client_id": client["client_id"], "decision": "approved", "auth_method": auth_method},
        )
        return _redirect_with({"code": code, "state": state})

    async def handle_oauth_token(request: Request) -> JSONResponse:
        ip = client_ip(request)
        if is_ip_rate_limited(ip):
            return _no_store_json(
                {"error": "invalid_request", "error_description": "Rate limited"},
                status_code=429,
                request=request,
                allow_methods="POST, OPTIONS",
            )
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
            return _no_store_json(
                {"error": "invalid_request", "error_description": str(exc)},
                status_code=400,
                request=request,
                allow_methods="POST, OPTIONS",
            )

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
                return _no_store_json(
                    {"error": "invalid_grant", "error_description": "Invalid, expired, or mismatched authorization code / PKCE verifier"},
                    status_code=400,
                    request=request,
                    allow_methods="POST, OPTIONS",
                )
            audit_event(ip, "POST", "/oauth/token", 200, {"grant_type": grant_type, "client_id": cid})
            return _no_store_json(tok, status_code=200, request=request, allow_methods="POST, OPTIONS")

        if grant_type == "refresh_token":
            tok = await asyncio.to_thread(
                oauth_store.refresh,
                refresh_token=params.get("refresh_token", ""),
                client_id=cid,
            )
            if not tok:
                record_auth_failure(ip)
                audit_event(ip, "POST", "/oauth/token", 400, {"grant_type": grant_type, "result": "invalid_grant"})
                return _no_store_json(
                    {"error": "invalid_grant", "error_description": "Invalid or revoked refresh_token"},
                    status_code=400,
                    request=request,
                    allow_methods="POST, OPTIONS",
                )
            audit_event(ip, "POST", "/oauth/token", 200, {"grant_type": grant_type, "client_id": cid})
            return _no_store_json(tok, status_code=200, request=request, allow_methods="POST, OPTIONS")

        return _no_store_json(
            {"error": "unsupported_grant_type", "error_description": f"Unsupported grant_type: {grant_type}"},
            status_code=400,
            request=request,
            allow_methods="POST, OPTIONS",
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
                "Edit with files_patch (single or atomic multi-file up to 20 files), files_write (<=2 MiB), files_move, or files_delete; "
                "roll back any edit atomically with checkpoints_manage(action='list'|'diff'|'restore'); "
                "probe dev servers with local_http_check; run <=30s tools via exec_tool and long commands via job_submit(wait_sec=25) + job_status(wait_sec=25, stdout_offset=...)."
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

    return [
        Route("/.well-known/oauth-protected-resource", handle_protected_resource_metadata, methods=["GET"]),
        Route("/.well-known/oauth-protected-resource", _preflight_handler("GET, OPTIONS"), methods=["OPTIONS"]),
        Route("/.well-known/oauth-protected-resource/mcp", handle_protected_resource_metadata, methods=["GET"]),
        Route("/.well-known/oauth-protected-resource/mcp", _preflight_handler("GET, OPTIONS"), methods=["OPTIONS"]),
        Route("/.well-known/oauth-authorization-server", handle_auth_server_metadata, methods=["GET"]),
        Route("/.well-known/oauth-authorization-server", _preflight_handler("GET, OPTIONS"), methods=["OPTIONS"]),
        Route("/.well-known/oauth-authorization-server/mcp", handle_auth_server_metadata, methods=["GET"]),
        Route("/.well-known/oauth-authorization-server/mcp", _preflight_handler("GET, OPTIONS"), methods=["OPTIONS"]),
        Route("/.well-known/openid-configuration", handle_auth_server_metadata, methods=["GET"]),
        Route("/.well-known/openid-configuration", _preflight_handler("GET, OPTIONS"), methods=["OPTIONS"]),
        Route("/oauth/register", handle_oauth_register, methods=["POST"]),
        Route("/oauth/register", _preflight_handler("POST, OPTIONS"), methods=["OPTIONS"]),
        Route("/oauth/authorize", handle_oauth_authorize_get, methods=["GET"]),
        Route("/oauth/authorize", handle_oauth_authorize_post, methods=["POST"]),
        Route("/oauth/authorize", _preflight_handler("GET, POST, OPTIONS"), methods=["OPTIONS"]),
        Route("/oauth/token", handle_oauth_token, methods=["POST"]),
        Route("/oauth/token", _preflight_handler("POST, OPTIONS"), methods=["OPTIONS"]),
        Route("/mcp", handle_mcp_post, methods=["POST"]),
        Route("/mcp", handle_mcp_get, methods=["GET", "HEAD"]),
        Route("/mcp", handle_mcp_delete, methods=["DELETE"]),
        Route("/mcp", _preflight_handler("POST, GET, HEAD, DELETE, OPTIONS"), methods=["OPTIONS"]),
    ]
