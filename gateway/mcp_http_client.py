#!/usr/bin/env python3
"""
Streamable HTTP MCP Transport & OAuth 2.1 PKCE Client (`gateway/mcp_http_client.py`).

Zero third-party dependencies (Python 3.11+ stdlib only).

Capabilities:
- Validates remote HTTP MCP URLs (`https://` anywhere, `http://` restricted to loopback)
  and custom request headers (CR/LF/NUL/forbidden header protection).
- Sends JSON-RPC 2.0 requests/notifications over MCP Streamable HTTP (`POST`), parses
  both `application/json` and `text/event-stream` (SSE) responses within bounded memory,
  tracks `Mcp-Session-Id` / `MCP-Protocol-Version`, and blocks cross-origin redirects.
- Implements lightweight RFC 9728 / RFC 8414 / RFC 7591 OAuth 2.1 PKCE login + token
  refresh persisted atomically with owner-only ACLs (`<home_dir>/mcp_hub_oauth.json`).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import html
import json
import logging
import os
from pathlib import Path
import re
import secrets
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
_FORBIDDEN_CUSTOM_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "connection"})


def _tighten_acl(path: Path) -> None:
    if callable(getattr(cfg, "tighten_file_acl", None)):
        try:
            if os.name == "nt" and callable(getattr(cfg, "is_owner_only_dir_cached", None)):
                if not cfg.is_owner_only_dir_cached(path.parent):
                    cfg.tighten_file_acl(path.parent, is_dir=True)
            cfg.tighten_file_acl(path, is_dir=False, skip_if_parent_inherited=True)
            return
        except Exception:
            pass
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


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


class _NoCrossOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect handler preventing credential/API-key leakage to other origins."""

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> urllib.request.Request | None:
        old_p = urllib.parse.urlsplit(req.full_url)
        joined = urllib.parse.urljoin(req.full_url, newurl)
        new_p = urllib.parse.urlsplit(joined)
        old_port = old_p.port or (443 if old_p.scheme.lower() == "https" else 80)
        new_port = new_p.port or (443 if new_p.scheme.lower() == "https" else 80)
        if (
            old_p.scheme.lower() != new_p.scheme.lower()
            or (old_p.hostname or "").lower() != (new_p.hostname or "").lower()
            or old_port != new_port
        ):
            raise urllib.error.HTTPError(
                joined,
                code,
                "Blocked cross-origin redirect on authenticated MCP HTTP request",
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


def parse_sse_jsonrpc(raw_bytes: bytes, expected_id: int | str | None = None) -> dict[str, Any] | None:
    """Extract the matching JSON-RPC message object from a `text/event-stream` response."""
    text = raw_bytes.decode("utf-8", errors="replace")
    data_lines: list[str] = []
    candidates: list[dict[str, Any]] = []

    def _flush() -> None:
        if not data_lines:
            return
        chunk = "\n".join(data_lines).strip()
        data_lines.clear()
        if not chunk:
            return
        try:
            obj = json.loads(chunk)
        except json.JSONDecodeError:
            return
        if isinstance(obj, dict):
            candidates.append(obj)

    for line in text.splitlines():
        if line == "":
            _flush()
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            val = line[5:]
            if val.startswith(" "):
                val = val[1:]
            data_lines.append(val)
    _flush()

    if expected_id is not None:
        for obj in candidates:
            if _same_id(obj.get("id"), expected_id) and ("result" in obj or "error" in obj):
                return obj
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
            if k.lower() not in ("content-type", "accept"):
                req_headers[k] = v
    if session_id:
        req_headers["Mcp-Session-Id"] = session_id
    if protocol_version:
        req_headers["MCP-Protocol-Version"] = protocol_version

    encoded = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(target_url, data=encoded, headers=req_headers, method="POST")
    opener = urllib.request.build_opener(_NoCrossOriginRedirectHandler())
    expected_id = body.get("id")

    try:
        with opener.open(req, timeout=max(1.0, float(timeout_sec))) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            resp_sid = str(resp.headers.get("Mcp-Session-Id") or "").strip()
            resp_pv = str(resp.headers.get("MCP-Protocol-Version") or "").strip()
            ctype = str(resp.headers.get("Content-Type") or "").lower()
            raw = _read_bounded(resp)

            if status in (202, 204) or not raw.strip():
                return HttpRpcResult(
                    status=status,
                    payload=None,
                    session_id=resp_sid,
                    protocol_version=resp_pv,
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

            return HttpRpcResult(
                status=status,
                payload=parsed,
                session_id=resp_sid,
                protocol_version=resp_pv,
            )
    except urllib.error.HTTPError as err:
        resp_sid = str(err.headers.get("Mcp-Session-Id") or "").strip() if err.headers else ""
        www_auth = str(err.headers.get("WWW-Authenticate") or "").strip() if err.headers else ""
        snippet = ""
        try:
            raw_err = _read_bounded(err, limit=8192)
            snippet = raw_err.decode("utf-8", errors="replace").strip()[:512]
        except Exception:
            pass
        return HttpRpcResult(
            status=int(err.code),
            payload=None,
            session_id=resp_sid,
            www_authenticate=www_auth,
            error_text=snippet or str(err.reason or f"HTTP {err.code}"),
        )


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
                if k.lower() != "mcp-session-id":
                    req_headers[k] = v
        except ValueError:
            pass
    req = urllib.request.Request(target_url, headers=req_headers, method="DELETE")
    opener = urllib.request.build_opener(_NoCrossOriginRedirectHandler())
    try:
        with opener.open(req, timeout=max(0.5, float(timeout_sec))):
            pass
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Lightweight OAuth 2.1 PKCE + Dynamic Client Registration Store
# ---------------------------------------------------------------------------


def _http_get_json(url: str, *, timeout_sec: float = 15.0) -> dict[str, Any] | None:
    target = validate_http_url(url)
    req = urllib.request.Request(target, headers={"Accept": "application/json", "User-Agent": "gembridge-hub/0.10"})
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            if int(getattr(resp, "status", 200)) >= 400:
                return None
            raw = _read_bounded(resp, limit=1024 * 1024)
            data = json.loads(raw.decode("utf-8", errors="replace"))
            return data if isinstance(data, dict) else None
    except Exception:
        return None


def _http_post_json(url: str, body: dict[str, Any], *, timeout_sec: float = 15.0) -> dict[str, Any]:
    target = validate_http_url(url)
    encoded = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        target,
        data=encoded,
        headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "gembridge-hub/0.10"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        raw = _read_bounded(resp, limit=1024 * 1024)
        data = json.loads(raw.decode("utf-8", errors="replace"))
        if not isinstance(data, dict):
            raise RuntimeError("OAuth endpoint did not return a JSON object")
        return data


def _http_post_form(url: str, form: dict[str, str], *, timeout_sec: float = 15.0) -> dict[str, Any]:
    target = validate_http_url(url)
    encoded = urllib.parse.urlencode(form).encode("utf-8")
    req = urllib.request.Request(
        target,
        data=encoded,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": "gembridge-hub/0.10",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            raw = _read_bounded(resp, limit=1024 * 1024)
            data = json.loads(raw.decode("utf-8", errors="replace"))
            if not isinstance(data, dict):
                raise RuntimeError("Token endpoint returned non-object JSON")
            return data
    except urllib.error.HTTPError as err:
        detail = ""
        try:
            detail = _read_bounded(err, limit=4096).decode("utf-8", errors="replace")[:300]
        except Exception:
            pass
        raise RuntimeError(f"OAuth token request failed (HTTP {err.code}): {detail or err.reason}") from err


def discover_oauth_metadata(server_url: str) -> dict[str, Any]:
    """Discover RFC 9728 Protected Resource + RFC 8414 Authorization Server metadata."""
    target = validate_http_url(server_url)
    parts = urllib.parse.urlsplit(target)
    origin = f"{parts.scheme}://{parts.netloc}"
    path_suffix = parts.path.rstrip("/")

    prm: dict[str, Any] | None = None
    prm_candidates = [f"{origin}/.well-known/oauth-protected-resource{path_suffix}", f"{origin}/.well-known/oauth-protected-resource"]
    for cand in prm_candidates:
        prm = _http_get_json(cand)
        if prm:
            break

    auth_servers = prm.get("authorization_servers") if isinstance(prm, dict) else None
    issuer = str(auth_servers[0]).rstrip("/") if (isinstance(auth_servers, list) and auth_servers) else origin
    validate_http_url(issuer)

    as_meta: dict[str, Any] | None = None
    for suffix in ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"):
        as_meta = _http_get_json(f"{issuer}{suffix}")
        if as_meta and as_meta.get("authorization_endpoint") and as_meta.get("token_endpoint"):
            break
    if not as_meta or not as_meta.get("authorization_endpoint") or not as_meta.get("token_endpoint"):
        raise RuntimeError(f"Remote MCP server at {server_url} does not expose OAuth discovery endpoints")

    scopes_raw = (prm or {}).get("scopes_supported") or as_meta.get("scopes_supported")
    scopes = [str(s) for s in scopes_raw if isinstance(s, str) and s.strip()] if isinstance(scopes_raw, list) else []
    return {
        "issuer": issuer,
        "resource": str((prm or {}).get("resource") or target),
        "authorization_endpoint": validate_http_url(str(as_meta["authorization_endpoint"])),
        "token_endpoint": validate_http_url(str(as_meta["token_endpoint"])),
        "registration_endpoint": (
            validate_http_url(str(as_meta["registration_endpoint"]))
            if as_meta.get("registration_endpoint")
            else ""
        ),
        "scopes": scopes,
    }


class RemoteOAuthStore:
    """Owner-only persistent store for external remote MCP OAuth 2.1 tokens."""

    def __init__(self, home_dir: Path) -> None:
        self.path = Path(home_dir) / REMOTE_OAUTH_FILENAME
        self._lock = threading.RLock()
        self._tokens: dict[str, dict[str, Any]] = {}
        self._active_servers: dict[str, HTTPServer] = {}
        self._load()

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

    def has_token(self, server_name: str) -> bool:
        with self._lock:
            rec = self._tokens.get(server_name)
            return bool(isinstance(rec, dict) and rec.get("access_token"))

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
            srv = self._active_servers.pop(server_name, None)
            existed = server_name in self._tokens
            self._tokens.pop(server_name, None)
            if existed:
                self._save_locked()
        if srv is not None:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        return existed

    def set_token_record(self, server_name: str, record: dict[str, Any]) -> None:
        with self._lock:
            self._tokens[server_name] = dict(record)
            self._save_locked()

    def get_valid_access_token(self, server_name: str) -> str | None:
        """Return valid access token, refreshing transparently when near expiry."""
        with self._lock:
            rec = dict(self._tokens.get(server_name) or {})
        token = str(rec.get("access_token") or "").strip()
        if not token:
            return None
        expires_at = rec.get("expires_at")
        if isinstance(expires_at, (int, float)) and time.time() < (float(expires_at) - 60.0):
            return token
        if expires_at is None:
            return token
        return self.refresh_access_token(server_name)

    def refresh_access_token(self, server_name: str) -> str | None:
        with self._lock:
            rec = dict(self._tokens.get(server_name) or {})
        refresh_tok = str(rec.get("refresh_token") or "").strip()
        token_ep = str(rec.get("token_endpoint") or "").strip()
        client_id = str(rec.get("client_id") or "").strip()
        if not refresh_tok or not token_ep or not client_id:
            return None
        form: dict[str, str] = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_tok,
            "client_id": client_id,
        }
        if rec.get("resource"):
            form["resource"] = str(rec["resource"])
        if rec.get("client_secret"):
            form["client_secret"] = str(rec["client_secret"])
        try:
            resp = _http_post_form(token_ep, form)
        except Exception as exc:
            log.warning("OAuth refresh failed for MCP server '%s': %s", server_name, exc)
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
        timeout_sec: float = DEFAULT_OAUTH_TIMEOUT_SEC,
    ) -> dict[str, Any]:
        """Start an OAuth 2.1 PKCE browser flow with dynamic client registration."""
        meta = discover_oauth_metadata(server_url)
        state = secrets.token_urlsafe(24)
        code_verifier = secrets.token_urlsafe(48)
        code_challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
            .rstrip(b"=")
            .decode("ascii")
        )

        # Cancel any prior pending loopback listener for this server
        with self._lock:
            prev_srv = self._active_servers.pop(server_name, None)
        if prev_srv is not None:
            try:
                prev_srv.shutdown()
                prev_srv.server_close()
            except Exception:
                pass

        store_ref = self
        result_holder: dict[str, str] = {}
        done_event = threading.Event()

        class _CallbackHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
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
                    result_holder["error"] = desc
                    self._reply(400, f"Authorization failed: {desc}")
                    done_event.set()
                    return
                if not got_code:
                    self._reply(400, "Missing authorization code.")
                    return
                result_holder["code"] = got_code
                self._reply(200, "GemBridge MCP authorization succeeded. You may close this tab and return to GemBridge.")
                done_event.set()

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
        httpd.timeout = 1.0
        port = httpd.server_address[1]
        redirect_uri = f"http://127.0.0.1:{port}/callback"

        reg_ep = meta.get("registration_endpoint") or ""
        if not reg_ep:
            httpd.server_close()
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
        )
        client_id = str(reg_resp.get("client_id") or "").strip()
        if not client_id:
            httpd.server_close()
            raise RuntimeError("OAuth Dynamic Client Registration did not return a client_id")
        client_secret = str(reg_resp.get("client_secret") or "").strip()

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
            q_params["scope"] = " ".join(scopes[:12])
        authorize_url = f"{meta['authorization_endpoint']}?{urllib.parse.urlencode(q_params)}"

        with self._lock:
            self._active_servers[server_name] = httpd

        def _worker() -> None:
            deadline = time.monotonic() + max(15.0, float(timeout_sec))
            try:
                while not done_event.is_set() and time.monotonic() < deadline:
                    httpd.handle_request()
                code = result_holder.get("code")
                if not code:
                    return
                form: dict[str, str] = {
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "client_id": client_id,
                    "code_verifier": code_verifier,
                    "resource": meta["resource"],
                }
                if client_secret:
                    form["client_secret"] = client_secret
                tok = _http_post_form(meta["token_endpoint"], form)
                access_tok = str(tok.get("access_token") or "").strip()
                if not access_tok:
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
                        "client_id": client_id,
                        "client_secret": client_secret,
                        "access_token": access_tok,
                        "refresh_token": str(tok.get("refresh_token") or ""),
                        "expires_at": expires_at,
                        "updated_at": time.time(),
                    },
                )
                if callable(on_complete):
                    try:
                        on_complete()
                    except Exception as exc:
                        log.debug("OAuth post-login callback failed for %s: %s", server_name, exc)
            except Exception as exc:
                log.warning("OAuth PKCE flow error for %s: %s", server_name, exc)
            finally:
                with store_ref._lock:
                    if store_ref._active_servers.get(server_name) is httpd:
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
