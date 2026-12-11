#!/usr/bin/env python3
"""
Streamable HTTP MCP Transport & OAuth 2.1 PKCE Client (`gateway/mcp_http_client.py`).

Zero third-party dependencies (Python 3.11+ stdlib only).

Capabilities:
- Validates remote HTTP MCP URLs (`https://` anywhere, `http://` restricted to loopback)
  and custom request headers (CR/LF/NUL/forbidden hop-by-hop header protection).
- Reuses HTTP/1.1 keep-alive connections safely via stdlib `http.client`, sends JSON-RPC 2.0
  requests/notifications over MCP Streamable HTTP (`POST`), streams `text/event-stream` (SSE)
  incrementally without waiting for stream EOF, tracks `Mcp-Session-Id` / `MCP-Protocol-Version`,
  and blocks cross-origin redirects & SSRF to private/metadata IPs.
- Implements RFC 9728 / RFC 8414 / RFC 7591 OAuth 2.1 PKCE login + token exchange before
  confirming success in browser, origin-bound token lookup, single-flight token refresh, and
  owner-only atomic persistence (`<home_dir>/mcp_hub_oauth.json`).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import html
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import tempfile
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

from . import config as cfg

log = logging.getLogger("gembridge.mcp_http_client")

VALID_TRANSPORTS = ("stdio", "http")
REMOTE_OAUTH_FILENAME = "mcp_hub_oauth.json"
MAX_HTTP_RESPONSE_BYTES = 16 * 1024 * 1024  # 16 MiB cap
MAX_HTTP_URL_CHARS = 2048
MAX_HTTP_HEADERS = 50
DEFAULT_OAUTH_TIMEOUT_SEC = 180.0

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,128}$")
_FORBIDDEN_CUSTOM_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "te",
        "upgrade",
        "keep-alive",
        "trailer",
        "proxy-connection",
    }
)
_PROTOCOL_MANAGED_HEADERS = frozenset({"content-type", "accept", "mcp-session-id", "mcp-protocol-version"})
_SENSITIVE_QUERY_KEYS = frozenset(
    {"key", "api_key", "apikey", "token", "access_token", "refresh_token", "secret", "auth", "password", "sig"}
)


def _tighten_acl(path: Path) -> None:
    if callable(getattr(cfg, "tighten_file_acl", None)):
        try:
            if os.name == "nt" and callable(getattr(cfg, "is_owner_only_dir_cached", None)):
                if not cfg.is_owner_only_dir_cached(path.parent):
                    res_dir = cfg.tighten_file_acl(path.parent, is_dir=True)
                    if isinstance(res_dir, tuple) and res_dir and not res_dir[0]:
                        log.warning("Failed to tighten directory ACL on %s: %s", path.parent, res_dir[1])
            res_file = cfg.tighten_file_acl(path, is_dir=False, skip_if_parent_inherited=True)
            if isinstance(res_file, tuple) and res_file and not res_file[0]:
                log.warning("Failed to tighten file ACL on %s: %s", path, res_file[1])
            return
        except Exception as exc:
            log.warning("ACL hardening error on %s: %s", path, exc)
            return
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError as exc:
            log.warning("chmod 0600 failed on %s: %s", path, exc)


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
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
        _tighten_acl(tmp_path)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _url_origin(url: str) -> tuple[str, str, int]:
    parts = urllib.parse.urlsplit((url or "").strip())
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").strip().lower().strip("[]")
    port = parts.port or (443 if scheme == "https" else 80)
    return scheme, host, port


def is_loopback_url(url: str) -> bool:
    """Return True when the URL targets localhost / 127.0.0.1 / ::1."""
    try:
        _, host, _ = _url_origin(url)
    except ValueError:
        return False
    return host in _LOOPBACK_HOSTS


def redact_url_secrets(url: str) -> tuple[str, list[str]]:
    """Mask secret-bearing query parameter values in URLs and return extracted secret values."""
    cleaned = (url or "").strip()
    if not cleaned or "?" not in cleaned:
        return cleaned, []
    try:
        parts = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return cleaned, []
    if not parts.query:
        return cleaned, []
    pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    secrets_found: list[str] = []
    masked_pairs: list[tuple[str, str]] = []
    changed = False
    for k, v in pairs:
        kl = k.strip().lower()
        is_secret = (
            kl in _SENSITIVE_QUERY_KEYS
            or kl.endswith("_key")
            or kl.endswith("_token")
            or kl.endswith("_secret")
        )
        if is_secret and v:
            changed = True
            if len(v) >= 6:
                secrets_found.append(v)
            masked_pairs.append((k, "[REDACTED_SECRET]"))
        else:
            masked_pairs.append((k, v))
    if not changed:
        return cleaned, []
    new_query = urllib.parse.urlencode(masked_pairs, doseq=True)
    masked_url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, new_query, parts.fragment))
    return masked_url, secrets_found


def validate_http_url(url: str) -> str:
    """Validate an MCP HTTP endpoint URL (https anywhere; http loopback-only; no embedded creds)."""
    if not isinstance(url, str):
        raise ValueError("Server 'url' must be a string")
    cleaned = url.strip()
    if not cleaned or len(cleaned) > MAX_HTTP_URL_CHARS or any(ch in cleaned for ch in ("\x00", "\r", "\n")):
        raise ValueError("Server 'url' must be a non-empty single-line URL (<=2048 chars)")
    parts = urllib.parse.urlsplit(cleaned)
    scheme = (parts.scheme or "").lower()
    if scheme not in ("https", "http"):
        raise ValueError(f"Unsupported MCP URL scheme {scheme!r}: must be 'https' or loopback 'http'")
    if parts.username is not None or parts.password is not None:
        raise ValueError("Server 'url' must not embed username/password credentials; use headers or OAuth")
    host = (parts.hostname or "").strip().lower().strip("[]")
    if not host:
        raise ValueError("Server 'url' must include a valid hostname")
    if scheme == "http" and host not in _LOOPBACK_HOSTS:
        raise ValueError("Plaintext 'http://' MCP URLs are restricted to loopback (localhost / 127.0.0.1 / ::1); use 'https://'")
    if parts.port is not None and not (1 <= int(parts.port) <= 65535):
        raise ValueError("Invalid port in server 'url'")
    return cleaned


def _is_private_or_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower().strip("[]")
    if not h or h in _LOOPBACK_HOSTS or h.endswith(".localhost") or h.endswith(".local") or h.endswith(".internal"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return bool(
            ip.is_loopback
            or ip.is_link_local
            or ip.is_private
            or ip.is_unspecified
            or ip.is_reserved
            or ip.is_multicast
        )
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return False
    for info in infos:
        addr_str = info[4][0].split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(addr_str)
            if (
                ip.is_loopback
                or ip.is_link_local
                or ip.is_private
                or ip.is_unspecified
                or ip.is_reserved
                or ip.is_multicast
            ):
                return True
        except ValueError:
            continue
    return False


def _validate_oauth_endpoint_url(url: str, *, allow_loopback: bool) -> str:
    """Enforce HTTPS and reject loopback/private/link-local SSRF targets for remote OAuth metadata."""
    cleaned = validate_http_url(url)
    parts = urllib.parse.urlsplit(cleaned)
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").strip().lower().strip("[]")
    if not allow_loopback:
        if scheme != "https":
            raise ValueError(f"Remote OAuth endpoint must use https://: {cleaned}")
        if _is_private_or_loopback_host(host):
            raise ValueError(f"Refusing private/loopback OAuth endpoint target for remote MCP server: {host}")
    return cleaned


def validate_http_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    """Validate custom HTTP headers map against injection and forbidden hop-by-hop keys."""
    if headers is None:
        return {}
    if not isinstance(headers, dict):
        raise ValueError("Server 'headers' must be an object mapping header names to string values")
    if len(headers) > MAX_HTTP_HEADERS:
        raise ValueError(f"Server 'headers' cannot exceed {MAX_HTTP_HEADERS} entries")
    cleaned: dict[str, str] = {}
    seen_lower: dict[str, str] = {}
    for k, v in headers.items():
        if not isinstance(k, str):
            raise ValueError("HTTP header names must be strings")
        ks = k.strip()
        if not _HEADER_NAME_RE.fullmatch(ks):
            raise ValueError(f"Invalid HTTP header name: {k!r}")
        kl = ks.lower()
        if kl in _FORBIDDEN_CUSTOM_HEADERS:
            raise ValueError(f"Forbidden HTTP header override: {ks!r}")
        vs = "" if v is None else str(v)
        if any(ch in vs for ch in ("\x00", "\r", "\n")) or len(vs) > 8192:
            raise ValueError(f"Invalid HTTP header value for {ks!r}")
        if kl in seen_lower:
            cleaned.pop(seen_lower[kl], None)
        seen_lower[kl] = ks
        cleaned[ks] = vs
    return cleaned


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect validator blocking SSRF, scheme downgrades, and cross-origin POST leakage."""

    def __init__(self, *, allow_loopback: bool, block_cross_origin_post: bool = True) -> None:
        self.allow_loopback = allow_loopback
        self.block_cross_origin_post = block_cross_origin_post

    def redirect_request(
        self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> urllib.request.Request | None:
        joined = urllib.parse.urljoin(req.full_url, newurl)
        try:
            _validate_oauth_endpoint_url(joined, allow_loopback=self.allow_loopback)
        except ValueError as exc:
            raise urllib.error.HTTPError(joined, code, str(exc), headers, fp) from exc
        old_origin = _url_origin(req.full_url)
        new_origin = _url_origin(joined)
        if old_origin[0] == "https" and new_origin[0] != "https":
            raise urllib.error.HTTPError(joined, code, "Blocked HTTPS->HTTP redirect downgrade", headers, fp)
        if self.block_cross_origin_post and req.get_method().upper() == "POST" and old_origin != new_origin:
            raise urllib.error.HTTPError(
                joined,
                code,
                "Blocked cross-origin redirect on authenticated OAuth POST request",
                headers,
                fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, joined)


def _same_id(a: Any, b: Any) -> bool:
    if a == b:
        return True
    if a is not None and b is not None and str(a) == str(b):
        return True
    return False


def _match_jsonrpc_message(obj: Any, expected_id: int | str | None) -> dict[str, Any] | None:
    if isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict):
                if expected_id is not None and _same_id(item.get("id"), expected_id) and ("result" in item or "error" in item):
                    return item
                if expected_id is None and ("result" in item or "error" in item):
                    return item
        return None
    if not isinstance(obj, dict):
        return None
    if expected_id is not None:
        if _same_id(obj.get("id"), expected_id) and ("result" in obj or "error" in obj):
            return obj
        return None
    if "result" in obj or "error" in obj:
        return obj
    return None


def parse_sse_jsonrpc(raw_bytes: bytes, expected_id: int | str | None = None) -> dict[str, Any] | None:
    """Extract the matching JSON-RPC response object from buffered `text/event-stream` bytes."""
    text = raw_bytes.decode("utf-8", errors="replace")
    data_lines: list[str] = []
    candidates: list[dict[str, Any]] = []

    def _flush() -> dict[str, Any] | None:
        if not data_lines:
            return None
        chunk = "\n".join(data_lines).strip()
        data_lines.clear()
        if not chunk:
            return None
        try:
            obj = json.loads(chunk)
        except json.JSONDecodeError:
            return None
        matched = _match_jsonrpc_message(obj, expected_id)
        if matched is not None:
            return matched
        if isinstance(obj, dict):
            candidates.append(obj)
        elif isinstance(obj, list):
            for item in obj:
                if isinstance(item, dict):
                    candidates.append(item)
        return None

    for line in text.splitlines():
        if line == "":
            hit = _flush()
            if hit is not None:
                return hit
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            val = line[5:]
            if val.startswith(" "):
                val = val[1:]
            data_lines.append(val)
    hit = _flush()
    if hit is not None:
        return hit

    if expected_id is not None:
        return None
    for obj in reversed(candidates):
        if "result" in obj or "error" in obj or "jsonrpc" in obj:
            return obj
    return candidates[-1] if candidates else None


@dataclass
class HttpRpcResult:
    status: int
    payload: dict[str, Any] | None = None
    session_id: str = ""
    protocol_version: str = ""
    www_authenticate: str = ""
    error_text: str = ""


def _read_bounded(fp: Any, limit: int = MAX_HTTP_RESPONSE_BYTES) -> bytes:
    raw = fp.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"MCP HTTP response exceeded {limit} bytes limit")
    return raw


def _read_sse_response(
    resp: http.client.HTTPResponse,
    conn: http.client.HTTPConnection,
    *,
    expected_id: int | str | None,
    timeout_sec: float,
) -> tuple[dict[str, Any] | None, bool]:
    """
    Stream-parse `text/event-stream` line-by-line until a matching JSON-RPC result arrives.

    Returns `(payload, can_reuse_conn)`.
    """
    deadline = time.monotonic() + max(1.0, float(timeout_sec))
    total_bytes = 0
    data_lines: list[str] = []

    def _flush() -> dict[str, Any] | None:
        if not data_lines:
            return None
        chunk = "\n".join(data_lines).strip()
        data_lines.clear()
        if not chunk:
            return None
        try:
            obj = json.loads(chunk)
        except json.JSONDecodeError:
            return None
        return _match_jsonrpc_message(obj, expected_id)

    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError(f"Timed out waiting for SSE response after {timeout_sec:.1f}s")
        if getattr(conn, "sock", None) is not None:
            try:
                conn.sock.settimeout(max(0.2, rem))
            except OSError:
                pass
        raw_line = resp.readline(65537)
        if not raw_line:
            hit = _flush()
            if hit is not None:
                return hit, True
            if expected_id is not None:
                raise RuntimeError("MCP HTTP SSE stream ended without a matching JSON-RPC response")
            return None, True
        total_bytes += len(raw_line)
        if total_bytes > MAX_HTTP_RESPONSE_BYTES:
            raise ValueError(f"MCP HTTP SSE response exceeded {MAX_HTTP_RESPONSE_BYTES} bytes limit")
        line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
        if line == "":
            hit = _flush()
            if hit is not None:
                # Server may keep SSE stream open after sending result; drop socket cleanly instead of poisoning keep-alive
                return hit, False
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            val = line[5:]
            if val.startswith(" "):
                val = val[1:]
            data_lines.append(val)


class _KeepAlivePool:
    """Thread-safe keep-alive `http.client` connection pool keyed by `(scheme, host, port)`."""

    def __init__(self, max_idle: int = 8, max_age_sec: float = 45.0) -> None:
        self._lock = threading.Lock()
        self._max_idle = max_idle
        self._max_age_sec = max_age_sec
        self._idle: dict[tuple[str, str, int], list[tuple[http.client.HTTPConnection, float]]] = {}
        self._ssl_ctx = ssl.create_default_context()

    def checkout(self, origin: tuple[str, str, int], timeout_sec: float) -> http.client.HTTPConnection:
        scheme, host, port = origin
        now = time.monotonic()
        with self._lock:
            bucket = self._idle.get(origin)
            while bucket:
                conn, ts = bucket.pop()
                if (now - ts) <= self._max_age_sec and getattr(conn, "sock", None) is not None:
                    conn.timeout = max(1.0, float(timeout_sec))
                    try:
                        conn.sock.settimeout(conn.timeout)
                    except OSError:
                        pass
                    return conn
                try:
                    conn.close()
                except Exception:
                    pass
        if scheme == "https":
            return http.client.HTTPSConnection(host, port=port, timeout=max(1.0, float(timeout_sec)), context=self._ssl_ctx)
        return http.client.HTTPConnection(host, port=port, timeout=max(1.0, float(timeout_sec)))

    def checkin(self, origin: tuple[str, str, int], conn: http.client.HTTPConnection) -> None:
        if getattr(conn, "sock", None) is None:
            try:
                conn.close()
            except Exception:
                pass
            return
        now = time.monotonic()
        with self._lock:
            bucket = self._idle.setdefault(origin, [])
            if len(bucket) >= self._max_idle:
                old, _ = bucket.pop(0)
                try:
                    old.close()
                except Exception:
                    pass
            bucket.append((conn, now))

    def close_all(self) -> None:
        with self._lock:
            buckets = list(self._idle.values())
            self._idle.clear()
        for bucket in buckets:
            for conn, _ in bucket:
                try:
                    conn.close()
                except Exception:
                    pass


_HTTP_POOL = _KeepAlivePool()


def _send_http_once(
    target_url: str,
    *,
    method: str,
    body_bytes: bytes | None,
    req_headers: dict[str, str],
    expected_id: int | str | None,
    timeout_sec: float,
) -> tuple[HttpRpcResult, str]:
    """Execute one HTTP request with keep-alive pooling; returns `(HttpRpcResult, redirect_location)`."""
    parts = urllib.parse.urlsplit(target_url)
    origin = _url_origin(target_url)
    path_q = parts.path or "/"
    if parts.query:
        path_q = f"{path_q}?{parts.query}"

    conn = _HTTP_POOL.checkout(origin, timeout_sec)
    reusable = False
    try:
        try:
            conn.request(method, path_q, body=body_bytes, headers=req_headers)
            resp = conn.getresponse()
        except (http.client.RemoteDisconnected, http.client.BadStatusLine, BrokenPipeError, ConnectionResetError, OSError):
            # Pooled idle socket might have been closed by peer; retry once on a fresh socket before failing
            try:
                conn.close()
            except Exception:
                pass
            conn = _HTTP_POOL.checkout(origin, timeout_sec)
            conn.request(method, path_q, body=body_bytes, headers=req_headers)
            resp = conn.getresponse()

        status = int(getattr(resp, "status", 200) or 200)
        resp_sid = str(resp.getheader("Mcp-Session-Id") or "").strip()
        resp_pv = str(resp.getheader("MCP-Protocol-Version") or "").strip()
        www_auth = str(resp.getheader("WWW-Authenticate") or "").strip()
        location = str(resp.getheader("Location") or "").strip()
        ctype = str(resp.getheader("Content-Type") or "").lower()
        conn_hdr = str(resp.getheader("Connection") or "").lower()

        if status in (301, 302, 303, 307, 308):
            _ = resp.read(4096)
            reusable = "close" not in conn_hdr and not getattr(resp, "will_close", True)
            return (
                HttpRpcResult(
                    status=status,
                    session_id=resp_sid,
                    protocol_version=resp_pv,
                    www_authenticate=www_auth,
                    error_text=location or str(resp.reason or f"HTTP {status}"),
                ),
                location,
            )

        if "text/event-stream" in ctype and status < 400 and expected_id is not None:
            parsed, can_reuse = _read_sse_response(resp, conn, expected_id=expected_id, timeout_sec=timeout_sec)
            reusable = can_reuse and "close" not in conn_hdr and not getattr(resp, "will_close", True)
            return (
                HttpRpcResult(
                    status=status,
                    payload=parsed,
                    session_id=resp_sid,
                    protocol_version=resp_pv,
                    www_authenticate=www_auth,
                ),
                "",
            )

        raw = _read_bounded(resp, limit=MAX_HTTP_RESPONSE_BYTES if status < 400 else 8192)
        reusable = "close" not in conn_hdr and not getattr(resp, "will_close", True)

        if status >= 400:
            snippet = raw.decode("utf-8", errors="replace").strip()[:512]
            return (
                HttpRpcResult(
                    status=status,
                    payload=None,
                    session_id=resp_sid,
                    protocol_version=resp_pv,
                    www_authenticate=www_auth,
                    error_text=snippet or str(resp.reason or f"HTTP {status}"),
                ),
                "",
            )

        if status in (202, 204) or not raw.strip():
            return (
                HttpRpcResult(
                    status=status,
                    payload=None,
                    session_id=resp_sid,
                    protocol_version=resp_pv,
                    www_authenticate=www_auth,
                ),
                "",
            )

        if "text/event-stream" in ctype:
            parsed = parse_sse_jsonrpc(raw, expected_id=expected_id)
        else:
            try:
                decoded = json.loads(raw.decode("utf-8", errors="replace"))
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"Invalid JSON response from MCP HTTP server: {exc}") from exc
            if isinstance(decoded, list):
                match = next(
                    (x for x in decoded if isinstance(x, dict) and _same_id(x.get("id"), expected_id)),
                    None,
                )
                parsed = match or (decoded[-1] if decoded and isinstance(decoded[-1], dict) else None)
            elif isinstance(decoded, dict):
                parsed = decoded
            else:
                raise RuntimeError("MCP HTTP JSON response must be a JSON object")

        return (
            HttpRpcResult(
                status=status,
                payload=parsed,
                session_id=resp_sid,
                protocol_version=resp_pv,
                www_authenticate=www_auth,
            ),
            "",
        )
    finally:
        if reusable:
            _HTTP_POOL.checkin(origin, conn)
        else:
            try:
                conn.close()
            except Exception:
                pass


def send_http_jsonrpc(
    url: str,
    body: dict[str, Any],
    *,
    headers: dict[str, str] | None = None,
    session_id: str = "",
    protocol_version: str = "",
    timeout_sec: float = 30.0,
) -> HttpRpcResult:
    """Execute one Streamable HTTP JSON-RPC POST request (runs cleanly in `asyncio.to_thread`)."""
    target_url = validate_http_url(url)
    req_headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": "gembridge-hub/0.10",
    }
    if headers:
        for k, v in validate_http_headers(headers).items():
            if k.lower() not in _PROTOCOL_MANAGED_HEADERS:
                req_headers[k] = v
    if session_id:
        req_headers["Mcp-Session-Id"] = session_id
    if protocol_version:
        req_headers["MCP-Protocol-Version"] = protocol_version

    encoded = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    expected_id = body.get("id")

    cur_url = target_url
    for _hop in range(3):
        res, location = _send_http_once(
            cur_url,
            method="POST",
            body_bytes=encoded,
            req_headers=req_headers,
            expected_id=expected_id,
            timeout_sec=timeout_sec,
        )
        if not location:
            return res
        joined = urllib.parse.urljoin(cur_url, location)
        if _url_origin(cur_url) != _url_origin(joined):
            return HttpRpcResult(
                status=res.status,
                session_id=res.session_id,
                www_authenticate=res.www_authenticate,
                error_text="Blocked cross-origin redirect on authenticated MCP HTTP request",
            )
        cur_url = validate_http_url(joined)

    return HttpRpcResult(status=308, error_text="Too many redirects on MCP HTTP request")


def send_http_delete_session(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    session_id: str = "",
    timeout_sec: float = 5.0,
) -> None:
    """Best-effort MCP Streamable HTTP session teardown (`DELETE`)."""
    if not session_id:
        return
    try:
        target_url = validate_http_url(url)
    except ValueError:
        return
    req_headers: dict[str, str] = {"User-Agent": "gembridge-hub/0.10", "Mcp-Session-Id": session_id}
    if headers:
        try:
            for k, v in validate_http_headers(headers).items():
                if k.lower() not in _PROTOCOL_MANAGED_HEADERS:
                    req_headers[k] = v
        except ValueError:
            pass
    try:
        _send_http_once(
            target_url,
            method="DELETE",
            body_bytes=None,
            req_headers=req_headers,
            expected_id=None,
            timeout_sec=max(0.5, float(timeout_sec)),
        )
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Lightweight OAuth 2.1 PKCE + Dynamic Client Registration Store
# ---------------------------------------------------------------------------


def _parse_www_authenticate(header_val: str) -> dict[str, str]:
    out: dict[str, str] = {}
    if not header_val or "bearer" not in header_val.lower():
        return out
    for m in re.finditer(r'([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)"', header_val):
        out[m.group(1).lower()] = m.group(2)
    return out


def _http_get_json(url: str, *, allow_loopback: bool = False, timeout_sec: float = 15.0) -> dict[str, Any] | None:
    target = _validate_oauth_endpoint_url(url, allow_loopback=allow_loopback)
    req = urllib.request.Request(target, headers={"Accept": "application/json", "User-Agent": "gembridge-hub/0.10"})
    opener = urllib.request.build_opener(
        _SafeRedirectHandler(allow_loopback=allow_loopback, block_cross_origin_post=False)
    )
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            if int(getattr(resp, "status", 200)) >= 400:
                return None
            raw = _read_bounded(resp, limit=1024 * 1024)
            data = json.loads(raw.decode("utf-8", errors="replace"))
            return data if isinstance(data, dict) else None
    except Exception:
        return None


def _http_post_json(
    url: str, body: dict[str, Any], *, allow_loopback: bool = False, timeout_sec: float = 15.0
) -> dict[str, Any]:
    target = _validate_oauth_endpoint_url(url, allow_loopback=allow_loopback)
    encoded = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        target,
        data=encoded,
        headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "gembridge-hub/0.10"},
        method="POST",
    )
    opener = urllib.request.build_opener(
        _SafeRedirectHandler(allow_loopback=allow_loopback, block_cross_origin_post=True)
    )
    with opener.open(req, timeout=timeout_sec) as resp:
        raw = _read_bounded(resp, limit=1024 * 1024)
        data = json.loads(raw.decode("utf-8", errors="replace"))
        if not isinstance(data, dict):
            raise RuntimeError("OAuth endpoint did not return a JSON object")
        return data


def _http_post_form(
    url: str,
    form: dict[str, str],
    *,
    allow_loopback: bool = False,
    basic_auth: tuple[str, str] | None = None,
    timeout_sec: float = 15.0,
) -> dict[str, Any]:
    target = _validate_oauth_endpoint_url(url, allow_loopback=allow_loopback)
    encoded = urllib.parse.urlencode(form).encode("utf-8")
    req_headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
        "User-Agent": "gembridge-hub/0.10",
    }
    if basic_auth is not None:
        cid, csec = basic_auth
        raw_creds = f"{urllib.parse.quote(cid, safe='')}:{urllib.parse.quote(csec, safe='')}".encode("utf-8")
        req_headers["Authorization"] = f"Basic {base64.b64encode(raw_creds).decode('ascii')}"
    req = urllib.request.Request(target, data=encoded, headers=req_headers, method="POST")
    opener = urllib.request.build_opener(
        _SafeRedirectHandler(allow_loopback=allow_loopback, block_cross_origin_post=True)
    )
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            raw = _read_bounded(resp, limit=1024 * 1024)
            data = json.loads(raw.decode("utf-8", errors="replace"))
            if not isinstance(data, dict):
                raise RuntimeError("Token endpoint returned non-object JSON")
            return data
    except urllib.error.HTTPError as err:
        detail = ""
        try:
            detail = _read_bounded(err, limit=1024).decode("utf-8", errors="replace")[:200]
        except Exception:
            pass
        raise RuntimeError(f"OAuth token request failed (HTTP {err.code}): {detail or err.reason}") from err


def _probe_www_authenticate(server_url: str, timeout_sec: float = 5.0) -> str:
    try:
        res = send_http_jsonrpc(
            server_url,
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}}},
            timeout_sec=timeout_sec,
        )
        return res.www_authenticate or ""
    except Exception:
        return ""


def discover_oauth_metadata(server_url: str, *, www_authenticate: str = "") -> dict[str, Any]:
    """Discover RFC 9728 Protected Resource + RFC 8414 Authorization Server metadata."""
    target = validate_http_url(server_url)
    allow_loopback = is_loopback_url(target)
    parts = urllib.parse.urlsplit(target)
    origin = f"{parts.scheme}://{parts.netloc}"
    path_suffix = parts.path.rstrip("/")

    wa = www_authenticate or _probe_www_authenticate(target)
    wa_params = _parse_www_authenticate(wa)
    wa_prm_url = (wa_params.get("resource_metadata") or "").strip()
    wa_scopes = [s for s in (wa_params.get("scope") or "").split() if s]

    prm_candidates_raw: list[str] = []
    if wa_prm_url:
        prm_candidates_raw.append(wa_prm_url)
    if path_suffix:
        prm_candidates_raw.append(f"{origin}/.well-known/oauth-protected-resource{path_suffix}")
    prm_candidates_raw.append(f"{origin}/.well-known/oauth-protected-resource")
    prm_candidates = list(dict.fromkeys(prm_candidates_raw))

    prm: dict[str, Any] | None = None
    for cand in prm_candidates:
        try:
            prm = _http_get_json(cand, allow_loopback=allow_loopback)
        except ValueError:
            prm = None
        if prm:
            break

    auth_servers = prm.get("authorization_servers") if isinstance(prm, dict) else None
    issuer = str(auth_servers[0]).rstrip("/") if (isinstance(auth_servers, list) and auth_servers) else origin
    _validate_oauth_endpoint_url(issuer, allow_loopback=allow_loopback)

    iss_parts = urllib.parse.urlsplit(issuer)
    iss_origin = f"{iss_parts.scheme}://{iss_parts.netloc}"
    iss_path = iss_parts.path.rstrip("/")
    as_candidates: list[str] = []
    if iss_path:
        as_candidates.extend(
            [
                f"{iss_origin}/.well-known/oauth-authorization-server{iss_path}",
                f"{iss_origin}/.well-known/openid-configuration{iss_path}",
            ]
        )
    as_candidates.extend(
        [
            f"{issuer}/.well-known/oauth-authorization-server",
            f"{issuer}/.well-known/openid-configuration",
        ]
    )

    as_meta: dict[str, Any] | None = None
    for cand in dict.fromkeys(as_candidates):
        as_meta = _http_get_json(cand, allow_loopback=allow_loopback)
        if as_meta and as_meta.get("authorization_endpoint") and as_meta.get("token_endpoint"):
            break
    if not as_meta or not as_meta.get("authorization_endpoint") or not as_meta.get("token_endpoint"):
        raise RuntimeError(f"Remote MCP server at {server_url} does not expose OAuth discovery endpoints")

    prm_scopes_raw = (prm or {}).get("scopes_supported")
    prm_scopes = [str(s) for s in prm_scopes_raw if isinstance(s, str) and s.strip()] if isinstance(prm_scopes_raw, list) else []
    scopes = wa_scopes or prm_scopes

    return {
        "issuer": issuer,
        "resource": str((prm or {}).get("resource") or target),
        "authorization_endpoint": _validate_oauth_endpoint_url(str(as_meta["authorization_endpoint"]), allow_loopback=allow_loopback),
        "token_endpoint": _validate_oauth_endpoint_url(str(as_meta["token_endpoint"]), allow_loopback=allow_loopback),
        "registration_endpoint": (
            _validate_oauth_endpoint_url(str(as_meta["registration_endpoint"]), allow_loopback=allow_loopback)
            if as_meta.get("registration_endpoint")
            else ""
        ),
        "scopes": scopes,
        "allow_loopback": allow_loopback,
    }


def _merge_query_params(base_url: str, extra: dict[str, str]) -> str:
    parts = urllib.parse.urlsplit(base_url)
    existing = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    existing_keys = {k for k, _ in existing}
    merged = list(existing) + [(k, v) for k, v in extra.items() if k not in existing_keys]
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(merged), parts.fragment))


class RemoteOAuthStore:
    """Owner-only persistent store for external remote MCP OAuth 2.1 tokens."""

    def __init__(self, home_dir: Path) -> None:
        self.path = Path(home_dir) / REMOTE_OAUTH_FILENAME
        self._lock = threading.RLock()
        self._refresh_locks: dict[str, threading.Lock] = {}
        self._tokens: dict[str, dict[str, Any]] = {}
        self._active_servers: dict[str, tuple[HTTPServer, threading.Event]] = {}
        self._load()

    def _get_refresh_lock(self, server_name: str) -> threading.Lock:
        with self._lock:
            lk = self._refresh_locks.get(server_name)
            if lk is None:
                lk = threading.Lock()
                self._refresh_locks[server_name] = lk
            return lk

    def _load(self) -> None:
        with self._lock:
            if not self.path.is_file():
                self._tokens = {}
                return
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8-sig"))
                servers = raw.get("servers") if isinstance(raw, dict) else None
                if isinstance(servers, dict):
                    self._tokens = {
                        str(k): dict(v) for k, v in servers.items() if isinstance(k, str) and isinstance(v, dict)
                    }
            except Exception:
                self._tokens = {}

    def _save_locked(self) -> None:
        _atomic_write_json(self.path, {"version": 1, "servers": self._tokens})

    @staticmethod
    def _origin_matches(rec: dict[str, Any], expected_url: str) -> bool:
        if not expected_url:
            return True
        rec_url = str(rec.get("url") or "").strip()
        if not rec_url:
            return False
        return _url_origin(rec_url) == _url_origin(expected_url)

    @staticmethod
    def _cancel_server_pair(pair: tuple[HTTPServer, threading.Event]) -> None:
        httpd, done_ev = pair
        done_ev.set()
        try:
            httpd.server_close()
        except Exception:
            pass

    def close_all(self) -> None:
        """Cancel all pending loopback OAuth callback servers and close pooled HTTP sockets."""
        with self._lock:
            pairs = list(self._active_servers.values())
            self._active_servers.clear()
        for pair in pairs:
            self._cancel_server_pair(pair)
        _HTTP_POOL.close_all()

    def has_token(self, server_name: str, *, expected_url: str = "") -> bool:
        with self._lock:
            rec = self._tokens.get(server_name)
            if not isinstance(rec, dict) or not rec.get("access_token"):
                return False
            if not self._origin_matches(rec, expected_url):
                return False
            exp = rec.get("expires_at")
            if isinstance(exp, (int, float)) and time.time() >= float(exp) and not str(rec.get("refresh_token") or "").strip():
                return False
            return True

    def collect_secrets(self, server_name: str | None = None) -> list[str]:
        out: list[str] = []
        with self._lock:
            records = (
                [self._tokens[server_name]]
                if (server_name and server_name in self._tokens)
                else list(self._tokens.values())
            )
            for rec in records:
                for key in ("access_token", "refresh_token", "client_secret"):
                    val = rec.get(key)
                    if isinstance(val, str) and len(val) >= 8:
                        out.append(val)
        return out

    def clear_server(self, server_name: str) -> bool:
        with self._lock:
            pair = self._active_servers.pop(server_name, None)
            existed = server_name in self._tokens
            self._tokens.pop(server_name, None)
            if existed:
                self._save_locked()
        if pair is not None:
            self._cancel_server_pair(pair)
        return existed

    def set_token_record(self, server_name: str, record: dict[str, Any]) -> None:
        with self._lock:
            self._tokens[server_name] = dict(record)
            self._save_locked()

    def get_valid_access_token(
        self, server_name: str, *, expected_url: str = "", allow_refresh: bool = True
    ) -> str | None:
        """Return valid access token for `expected_url`, refreshing transparently when near expiry."""
        with self._lock:
            rec = dict(self._tokens.get(server_name) or {})
        if not rec or not self._origin_matches(rec, expected_url):
            return None
        token = str(rec.get("access_token") or "").strip()
        if not token:
            return None
        expires_at = rec.get("expires_at")
        if expires_at is None:
            return token
        now = time.time()
        if now < (float(expires_at) - 60.0):
            return token
        if allow_refresh:
            refreshed = self.refresh_access_token(server_name, failed_token=token)
            if refreshed:
                return refreshed
        if now < float(expires_at):
            return token
        return None

    def refresh_access_token(self, server_name: str, *, failed_token: str = "") -> str | None:
        r_lock = self._get_refresh_lock(server_name)
        with r_lock:
            with self._lock:
                rec = dict(self._tokens.get(server_name) or {})
            cur_tok = str(rec.get("access_token") or "").strip()
            exp = rec.get("expires_at")
            if failed_token and cur_tok and cur_tok != failed_token:
                if exp is None or time.time() < (float(exp) - 30.0):
                    return cur_tok
            refresh_tok = str(rec.get("refresh_token") or "").strip()
            token_ep = str(rec.get("token_endpoint") or "").strip()
            client_id = str(rec.get("client_id") or "").strip()
            if not refresh_tok or not token_ep or not client_id:
                return None
            allow_loopback = is_loopback_url(str(rec.get("url") or token_ep))
            form: dict[str, str] = {
                "grant_type": "refresh_token",
                "refresh_token": refresh_tok,
                "client_id": client_id,
            }
            if rec.get("resource"):
                form["resource"] = str(rec["resource"])
            auth_method = str(rec.get("token_endpoint_auth_method") or "none").strip()
            c_sec = str(rec.get("client_secret") or "")
            basic_auth: tuple[str, str] | None = None
            if c_sec:
                if auth_method == "client_secret_basic":
                    basic_auth = (client_id, c_sec)
                else:
                    form["client_secret"] = c_sec
            try:
                resp = _http_post_form(token_ep, form, allow_loopback=allow_loopback, basic_auth=basic_auth)
            except Exception as exc:
                log.warning("OAuth refresh failed for MCP server '%s': %s", server_name, type(exc).__name__)
                return None
            new_access = str(resp.get("access_token") or "").strip()
            if not new_access:
                return None
            expires_in = resp.get("expires_in")
            new_exp = (time.time() + float(expires_in)) if isinstance(expires_in, (int, float)) else None
            rec["access_token"] = new_access
            if resp.get("refresh_token"):
                rec["refresh_token"] = str(resp["refresh_token"])
            rec["expires_at"] = new_exp
            rec["updated_at"] = time.time()
            self.set_token_record(server_name, rec)
            return new_access

    def start_pkce_flow(
        self,
        server_name: str,
        server_url: str,
        *,
        on_complete: Callable[[], None] | None = None,
        on_error: Callable[[str], None] | None = None,
        timeout_sec: float = DEFAULT_OAUTH_TIMEOUT_SEC,
    ) -> dict[str, Any]:
        """Start an OAuth 2.1 PKCE browser flow with Dynamic Client Registration."""
        meta = discover_oauth_metadata(server_url)
        allow_loopback = bool(meta.get("allow_loopback", False))
        state = secrets.token_urlsafe(24)
        code_verifier = secrets.token_urlsafe(48)
        code_challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
            .rstrip(b"=")
            .decode("ascii")
        )

        # Cancel any prior pending loopback listener cleanly (without BaseServer.shutdown() deadlock)
        with self._lock:
            prev_pair = self._active_servers.pop(server_name, None)
        if prev_pair is not None:
            self._cancel_server_pair(prev_pair)

        store_ref = self
        done_event = threading.Event()
        expected_hosts = {f"127.0.0.1:", f"localhost:"}

        httpd: HTTPServer | None = None
        try:
            class _CallbackHandler(BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                    return

                def do_GET(self) -> None:  # noqa: N802
                    host_hdr = str(self.headers.get("Host") or "").strip().lower()
                    if host_hdr and not any(host_hdr.startswith(p) for p in expected_hosts):
                        self._reply(400, "Invalid Host header.")
                        return
                    parsed = urllib.parse.urlsplit(self.path)
                    if parsed.path != "/callback":
                        self.send_response(404)
                        self.end_headers()
                        return
                    qs = urllib.parse.parse_qs(parsed.query)
                    got_state = (qs.get("state") or [""])[0]
                    got_err = (qs.get("error") or [""])[0]
                    got_code = (qs.get("code") or [""])[0]
                    if not secrets.compare_digest(got_state, state):
                        self._reply(400, "Invalid OAuth state parameter.")
                        return
                    if got_err:
                        desc = (qs.get("error_description") or [got_err])[0]
                        if callable(on_error):
                            try:
                                on_error(f"OAuth authorization failed: {desc[:200]}")
                            except Exception:
                                pass
                        self._reply(400, f"Authorization failed: {desc}")
                        done_event.set()
                        return
                    if not got_code:
                        self._reply(400, "Missing authorization code.")
                        return

                    # Exchange code BEFORE reporting success to browser
                    form: dict[str, str] = {
                        "grant_type": "authorization_code",
                        "code": got_code,
                        "redirect_uri": redirect_uri,
                        "client_id": client_id,
                        "code_verifier": code_verifier,
                        "resource": meta["resource"],
                    }
                    basic_auth: tuple[str, str] | None = None
                    if client_secret:
                        if auth_method == "client_secret_basic":
                            basic_auth = (client_id, client_secret)
                        else:
                            form["client_secret"] = client_secret
                    try:
                        tok = _http_post_form(
                            meta["token_endpoint"],
                            form,
                            allow_loopback=allow_loopback,
                            basic_auth=basic_auth,
                        )
                        access_tok = str(tok.get("access_token") or "").strip()
                        if not access_tok:
                            raise RuntimeError("Token endpoint response did not include an access_token")
                    except Exception as exc:
                        err_msg = f"OAuth token exchange failed: {type(exc).__name__}: {str(exc)[:180]}"
                        log.warning("OAuth PKCE token exchange error for %s: %s", server_name, type(exc).__name__)
                        if callable(on_error):
                            try:
                                on_error(err_msg)
                            except Exception:
                                pass
                        self._reply(502, f"Token exchange failed: {type(exc).__name__}. Check GemBridge logs and retry.")
                        done_event.set()
                        return

                    exp_in = tok.get("expires_in")
                    expires_at = (time.time() + float(exp_in)) if isinstance(exp_in, (int, float)) else None
                    store_ref.set_token_record(
                        server_name,
                        {
                            "url": server_url,
                            "resource": meta["resource"],
                            "issuer": meta["issuer"],
                            "token_endpoint": meta["token_endpoint"],
                            "token_endpoint_auth_method": auth_method,
                            "client_id": client_id,
                            "client_secret": client_secret,
                            "access_token": access_tok,
                            "refresh_token": str(tok.get("refresh_token") or ""),
                            "expires_at": expires_at,
                            "updated_at": time.time(),
                        },
                    )
                    self._reply(200, "GemBridge MCP authorization succeeded. You may close this tab and return to GemBridge.")
                    done_event.set()
                    if callable(on_complete):
                        try:
                            on_complete()
                        except Exception as exc:
                            log.debug("OAuth post-login callback failed for %s: %s", server_name, exc)

                def _reply(self, code: int, msg: str) -> None:
                    body = (
                        "<!doctype html><html><meta charset='utf-8'><title>GemBridge MCP OAuth</title>"
                        "<body style='font-family:system-ui,sans-serif;padding:2rem;max-width:520px;margin:auto'>"
                        f"<h2>{html.escape(msg)}</h2></body></html>"
                    ).encode("utf-8")
                    self.send_response(code)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(body)

            httpd = HTTPServer(("127.0.0.1", 0), _CallbackHandler)
            httpd.timeout = 0.5
            port = httpd.server_address[1]
            redirect_uri = f"http://127.0.0.1:{port}/callback"

            reg_ep = meta.get("registration_endpoint") or ""
            if not reg_ep:
                raise RuntimeError(f"OAuth server for {server_name} does not support Dynamic Client Registration")

            reg_resp = _http_post_json(
                reg_ep,
                {
                    "client_name": "GemBridge MCP Hub",
                    "redirect_uris": [redirect_uri],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                },
                allow_loopback=allow_loopback,
            )
            client_id = str(reg_resp.get("client_id") or "").strip()
            if not client_id:
                raise RuntimeError("OAuth Dynamic Client Registration did not return a client_id")
            client_secret = str(reg_resp.get("client_secret") or "").strip()
            auth_method = str(reg_resp.get("token_endpoint_auth_method") or ("client_secret_post" if client_secret else "none")).strip()
        except Exception:
            if httpd is not None:
                try:
                    httpd.server_close()
                except Exception:
                    pass
            raise

        scopes = meta.get("scopes") or []
        q_params: dict[str, str] = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "resource": meta["resource"],
        }
        if scopes:
            q_params["scope"] = " ".join(scopes[:20])
        authorize_url = _merge_query_params(meta["authorization_endpoint"], q_params)

        with self._lock:
            self._active_servers[server_name] = (httpd, done_event)

        def _worker() -> None:
            deadline = time.monotonic() + max(15.0, float(timeout_sec))
            try:
                while not done_event.is_set() and time.monotonic() < deadline:
                    try:
                        httpd.handle_request()
                    except (OSError, ValueError):
                        break
            finally:
                with store_ref._lock:
                    cur = store_ref._active_servers.get(server_name)
                    if cur is not None and cur[0] is httpd:
                        store_ref._active_servers.pop(server_name, None)
                try:
                    httpd.server_close()
                except Exception:
                    pass

        t = threading.Thread(target=_worker, name=f"mcp-hub-oauth-{server_name}", daemon=True)
        t.start()
        return {
            "ok": True,
            "server": server_name,
            "authorize_url": authorize_url,
            "redirect_uri": redirect_uri,
            "expires_in_sec": int(timeout_sec),
        }
