#!/usr/bin/env python3
"""
Automated Security & Functional Verification Suite for GemBridge (verify.py)

Verifies:
- Unauthenticated /health (200), invalid-Bearer /health (401), authenticated /health + /v1/spec
- Placeholder token rejection at gateway startup
- Rightmost X-Forwarded-For spoofing resistance (429) + throttled valid-token recovery (200)
- Workspace jail (403 on `..`, absolute escape, write-protected AGENTS.md / ACTIVE_SESSIONS.md,
  `.git/hooks`, Windows trailing-dot bypass `NOEXIST.key.`)
- Tool allowlist & zero-friction UX:
  * 403 on powershell, git push --force, git -C .., git diff external (with & without --no-index),
    git show --output=..., rg leading `/`, dangerous runner flags (go/cargo/pytest/npm/bun/python),
    session_sync --file outside, wt outside
  * 200 on git -C <subrepo> status, rg colon patterns (`http://...`), session_sync list
  * /v1/files/search excludes nested `.git/config` and `.env` even with user `glob: "*"`
- Secret redaction on file reads (including multi-line PEM & synthetic sk-proj key)
- Async `POST /jobs` -> `GET /jobs/{job_id}` -> `succeeded`
- Native Windows `rg.exe` shim: 120 KB `match`, `context`, non-UTF-8 `bytes`, and `PATH` self-skip
- Optional live Tailscale Funnel check (`--public-url https://...`)
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
from urllib.parse import parse_qs, urlencode, urlparse
import urllib.request

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

REPO_ROOT = Path(__file__).resolve().parent
GATEWAY_DIR = REPO_ROOT / "gateway"
if str(GATEWAY_DIR) not in sys.path:
    sys.path.insert(0, str(GATEWAY_DIR))

import config as cfg  # noqa: E402

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_LOOPBACK_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_DEFAULT_OPENER = urllib.request.build_opener()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _opener_for(url: str):
    low = url.lower()
    if low.startswith("http://127.0.0.1:") or low.startswith("http://localhost:") or low.startswith("http://[::1]:"):
        return _LOOPBACK_OPENER
    return _DEFAULT_OPENER


def _req(
    base: str,
    token: str,
    method: str,
    path: str,
    body=None,
    auth: bool = True,
    *,
    token_override: str | None = None,
    extra_headers: dict[str, str] | None = None,
):
    headers = {"Accept": "application/json"}
    if auth:
        headers["Authorization"] = f"Bearer {token if token_override is None else token_override}"
    if extra_headers:
        headers.update(extra_headers)
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    url = base.rstrip("/") + path
    r = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = _opener_for(url)
    try:
        with opener.open(r, timeout=20) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw), raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
        return e.code, parsed, raw


def _wait_health(base: str, timeout_s: float = 12.0) -> bool:
    deadline = time.monotonic() + timeout_s
    opener = _opener_for(base)
    while time.monotonic() < deadline:
        try:
            with opener.open(base + "/health", timeout=1.5) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def _setup_temp_workspace(ws: Path) -> Path:
    repo = ws / "sample-repo"
    repo.mkdir(parents=True, exist_ok=True)
    (ws / "AGENTS.md").write_text("# root governance\n", encoding="utf-8")
    (ws / "ACTIVE_SESSIONS.md").write_text("# board\n", encoding="utf-8")
    (repo / "hello.txt").write_text("url=http://example.com/api\nhello=world\n", encoding="utf-8")
    (repo / ".env").write_text("SECRET_VAL=LAGK_SENTINEL_ENV_9911\n", encoding="utf-8")

    git = shutil.which("git")
    if git:
        subprocess.run([git, "init"], cwd=str(repo), capture_output=True, check=True, creationflags=CREATE_NO_WINDOW)
        subprocess.run([git, "config", "user.name", "verify"], cwd=str(repo), capture_output=True, check=True, creationflags=CREATE_NO_WINDOW)
        subprocess.run([git, "config", "user.email", "verify@example.com"], cwd=str(repo), capture_output=True, check=True, creationflags=CREATE_NO_WINDOW)
        subprocess.run([git, "config", "lagktest.sentinel", "LAGK_SENTINEL_GITCFG_9922"], cwd=str(repo), capture_output=True, check=True, creationflags=CREATE_NO_WINDOW)
        subprocess.run([git, "add", "hello.txt"], cwd=str(repo), capture_output=True, check=True, creationflags=CREATE_NO_WINDOW)
        subprocess.run([git, "commit", "-m", "init"], cwd=str(repo), capture_output=True, check=True, creationflags=CREATE_NO_WINDOW)
    return repo


def _check_placeholder_token_rejected() -> tuple[bool, str]:
    with tempfile.TemporaryDirectory(prefix="lagk_weak_tok_") as td:
        root = Path(td)
        home = root / "home"
        ws = root / "ws"
        home.mkdir()
        ws.mkdir()
        env_file = home / "gateway.env"
        env_file.write_text(
            f"TASK_GATEWAY_TOKEN=REPLACE_WITH_64_HEX_RANDOM_TOKEN\n"
            f"TASK_GATEWAY_PORT={_free_port()}\n"
            f"TASK_GATEWAY_WORKSPACE_ROOT={ws}\n",
            encoding="utf-8",
        )
        sub_env = {
            k: v
            for k, v in os.environ.items()
            if k.upper() not in ("TASK_GATEWAY_TOKEN", "TASK_GATEWAY_WORKSPACE_ROOT", "TASK_GATEWAY_PORT", "LAGK_HOME", "LAGK_ENV_FILE")
        }
        sub_env["LAGK_HOME"] = str(home)
        sub_env["LAGK_ENV_FILE"] = str(env_file)
        try:
            proc = subprocess.run(
                [sys.executable, str(GATEWAY_DIR / "task_gateway.py")],
                cwd=str(home),
                env=sub_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=8,
                creationflags=CREATE_NO_WINDOW,
            )
            return proc.returncode != 0, f"rc={proc.returncode}"
        except subprocess.TimeoutExpired:
            return False, "gateway stayed alive with placeholder token!"


def _check_python_search_fallback(workspace_root: Path) -> tuple[bool, str]:
    """Verify POST /v1/files/search built-in pure-Python fallback end-to-end over HTTP."""
    with tempfile.TemporaryDirectory(prefix="lagk_pysearch_") as td:
        home = Path(td) / "home"
        (home / "state").mkdir(parents=True, exist_ok=True)
        (home / "logs").mkdir(parents=True, exist_ok=True)
        tok = secrets.token_hex(32)
        port = _free_port()
        env_file = home / "gateway.env"
        env_file.write_text(
            f"TASK_GATEWAY_TOKEN={tok}\n"
            f"TASK_GATEWAY_PORT={port}\n"
            f"TASK_GATEWAY_WORKSPACE_ROOT={workspace_root}\n"
            f"TASK_GATEWAY_SEARCH_ENGINE=python\n"
            f"LAGK_HOME={home}\n",
            encoding="utf-8",
        )
        sub_env = {
            k: v
            for k, v in os.environ.items()
            if k.upper()
            not in (
                "TASK_GATEWAY_TOKEN",
                "TASK_GATEWAY_WORKSPACE_ROOT",
                "TASK_GATEWAY_PORT",
                "TASK_GATEWAY_SEARCH_ENGINE",
                "LAGK_HOME",
                "LAGK_ENV_FILE",
                "TASK_GATEWAY_TRUSTED_PROXY_HOPS",
            )
        }
        sub_env["LAGK_HOME"] = str(home)
        sub_env["LAGK_ENV_FILE"] = str(env_file)
        sub_env["TASK_GATEWAY_PORT"] = str(port)
        sub_env["TASK_GATEWAY_WORKSPACE_ROOT"] = str(workspace_root)
        sub_env["TASK_GATEWAY_SEARCH_ENGINE"] = "python"

        probe_file = workspace_root / "_lagk_pysearch_probe.txt"
        probe_file.write_text(
            "secret_line=sk-proj-abcdefghijklmnopqrstuvwxyz123456\n"
            "-----BEGIN PRIVATE KEY-----\n"
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n"
            "-----END PRIVATE KEY-----\n",
            encoding="utf-8",
        )
        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(
                [sys.executable, str(GATEWAY_DIR / "task_gateway.py")],
                cwd=str(home),
                env=sub_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
            )
            base = f"http://127.0.0.1:{port}"
            if not _wait_health(base):
                return False, "fallback gateway failed to start"

            st_spec, spec_b, _ = _req(base, tok, "GET", "/v1/spec")
            if st_spec != 200 or spec_b.get("search_engine") != "python":
                return False, f"spec={st_spec}/{spec_b.get('search_engine')}"

            st_hit, hit_b, hit_raw = _req(
                base,
                tok,
                "POST",
                "/v1/files/search",
                {"pattern": "http://example.com", "path": ".", "glob": "sample-repo/*.{txt,md}"},
            )
            if not (st_hit == 200 and hit_b.get("engine") == "python" and hit_b.get("count") == 1 and "sample-repo/hello.txt:1:" in hit_raw):
                return False, f"hit={st_hit}/{hit_b}"

            st_file, file_b, _ = _req(
                base,
                tok,
                "POST",
                "/v1/files/search",
                {"pattern": "hello=world", "path": "sample-repo/hello.txt"},
            )
            if not (st_file == 200 and file_b.get("engine") == "python" and file_b.get("count") == 1):
                return False, f"single_file={st_file}/{file_b}"

            st_exc, exc_b, exc_raw = _req(
                base,
                tok,
                "POST",
                "/v1/files/search",
                {"pattern": "LAGK_SENTINEL_", "path": ".", "glob": "*"},
            )
            if not (
                st_exc == 200
                and exc_b.get("engine") == "python"
                and "LAGK_SENTINEL_ENV_9911" not in exc_raw
                and "LAGK_SENTINEL_GITCFG_9922" not in exc_raw
            ):
                return False, f"exclude={st_exc}/{exc_raw[:160]}"

            st_red, red_b, red_raw = _req(
                base,
                tok,
                "POST",
                "/v1/files/search",
                {"pattern": "secret_line=", "path": "."},
            )
            if not (
                st_red == 200
                and red_b.get("count", 0) >= 1
                and "sk-proj-abcdefghijklmnopqrstuvwxyz123456" not in red_raw
                and "[REDACTED_SECRET]" in red_raw
            ):
                return False, f"redact={st_red}/{red_raw[:160]}"

            st_pem, pem_b, pem_raw = _req(
                base,
                tok,
                "POST",
                "/v1/files/search",
                {"pattern": "MIIEvQIBADAN", "path": "."},
            )
            if not (st_pem == 200 and pem_b.get("count") == 0 and "MIIEvQIBADAN" not in pem_raw):
                return False, f"pem_leak={st_pem}/{pem_raw[:160]}"

            st_bad, _, _ = _req(base, tok, "POST", "/v1/files/search", {"pattern": "[unclosed", "path": "."})
            if st_bad != 400:
                return False, f"bad_regex={st_bad}"

            return True, "spec+hit+brace_glob+single_file+exclude+redact+pem+bad_regex"
        finally:
            try:
                probe_file.unlink(missing_ok=True)
            except OSError:
                pass
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http_raw(
    base: str,
    method: str,
    path: str,
    *,
    body_bytes: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], str]:
    req_headers = dict(headers or {})
    req = urllib.request.Request(base + path, data=body_bytes, headers=req_headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(req, timeout=timeout) as r:
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            return r.status, hdrs, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in e.headers.items()}
        return e.code, hdrs, e.read().decode("utf-8", errors="replace")


def _check_mcp_and_oauth(base: str, api_token: str, workspace_root: Path) -> tuple[bool, str]:
    """End-to-end test of RFC 9728 / RFC 8414 / DCR / OAuth 2.1 PKCE + Streamable HTTP /mcp."""
    # 1. Unauth /mcp returns 401 with RFC 9728 resource_metadata
    st401, hdr401, _ = _http_raw(
        base,
        "POST",
        "/mcp",
        body_bytes=b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}',
        headers={"Content-Type": "application/json"},
    )
    www = hdr401.get("www-authenticate", "")
    if st401 != 401 or "resource_metadata=" not in www or "/.well-known/oauth-protected-resource" not in www:
        return False, f"unauth_mcp={st401} www={www}"

    # 2. Well-known metadata
    st_pr, _, raw_pr = _http_raw(base, "GET", "/.well-known/oauth-protected-resource")
    st_as, _, raw_as = _http_raw(base, "GET", "/.well-known/oauth-authorization-server")
    if st_pr != 200 or st_as != 200:
        return False, f"well_known pr={st_pr} as={st_as}"
    pr = json.loads(raw_pr)
    asm = json.loads(raw_as)
    if not str(pr.get("resource", "")).endswith("/mcp") or "S256" not in asm.get("code_challenge_methods_supported", []):
        return False, f"bad_meta pr={pr} as={asm}"

    # 3. DCR rejects unsafe redirect_uri, accepts valid https redirect_uri
    st_bad_dcr, _, _ = _http_raw(
        base,
        "POST",
        "/oauth/register",
        body_bytes=json.dumps({"client_name": "evil", "redirect_uris": ["javascript:alert(1)"]}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    if st_bad_dcr != 400:
        return False, f"bad_dcr={st_bad_dcr}"

    cb_uri = "https://client.example/oauth/callback"
    st_dcr, _, raw_dcr = _http_raw(
        base,
        "POST",
        "/oauth/register",
        body_bytes=json.dumps({"client_name": "Verify MCP Client", "redirect_uris": [cb_uri]}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    if st_dcr != 201:
        return False, f"dcr={st_dcr} {raw_dcr[:120]}"
    client_id = json.loads(raw_dcr)["client_id"]

    # 4. OAuth 2.1 PKCE consent + code exchange + refresh rotation
    def _do_authorize(code_challenge: str, state: str, tok_val: str) -> tuple[int, dict[str, str], str]:
        q = urlencode(
            {
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": cb_uri,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
                "state": state,
                "scope": "mcp:tools",
            }
        )
        st_g, hdr_g, html_g = _http_raw(base, "GET", f"/oauth/authorize?{q}")
        if st_g != 200 or hdr_g.get("x-frame-options", "").upper() != "DENY":
            return st_g, hdr_g, f"get_consent_failed:{st_g}"
        if "form-action" in hdr_g.get("content-security-policy", "").lower():
            return 500, {}, "consent_csp_blocks_oauth_redirect"
        if str(workspace_root) in html_g:
            return 500, {}, "consent_leaked_full_abs_workspace_path"
        m_csrf = re.search(r'name="csrf"\s+value="([^"]+)"', html_g)
        if not m_csrf:
            return 500, {}, "missing_csrf"
        form_bytes = urlencode(
            {
                "csrf": m_csrf.group(1),
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": cb_uri,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
                "state": state,
                "scope": "mcp:tools",
                "resource": f"{base}/mcp",
                "gateway_token": tok_val,
                "decision": "approve",
            }
        ).encode("utf-8")
        return _http_raw(
            base,
            "POST",
            "/oauth/authorize",
            body_bytes=form_bytes,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )

    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")

    st_wrong_tok, _, _ = _do_authorize(challenge, "st_bad", "wrong_token_000000000000000000000000")
    if st_wrong_tok != 401:
        return False, f"wrong_consent_tok={st_wrong_tok}"

    # Tampered PKCE code_challenge against a CSRF token bound to original challenge must be rejected (400)
    q_tamper = urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": cb_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "st_tamper",
            "scope": "mcp:tools",
        }
    )
    st_tg, _, html_tg = _http_raw(base, "GET", f"/oauth/authorize?{q_tamper}")
    m_tcsrf = re.search(r'name="csrf"\s+value="([^"]+)"', html_tg)
    if st_tg != 200 or not m_tcsrf:
        return False, f"tamper_get={st_tg}"
    alt_challenge = base64.urlsafe_b64encode(hashlib.sha256(b"alt_verifier_000000000000000000000000000000000000000").digest()).rstrip(b"=").decode("ascii")
    st_tpost, _, _ = _http_raw(
        base,
        "POST",
        "/oauth/authorize",
        body_bytes=urlencode(
            {
                "csrf": m_tcsrf.group(1),
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": cb_uri,
                "code_challenge": alt_challenge,
                "code_challenge_method": "S256",
                "state": "st_tamper",
                "scope": "mcp:tools",
                "gateway_token": api_token,
                "decision": "approve",
            }
        ).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if st_tpost != 400:
        return False, f"csrf_binding_tamper={st_tpost}"

    st_auth1, hdr_auth1, _ = _do_authorize(challenge, "st_pkce_fail", api_token)
    if st_auth1 != 302:
        return False, f"auth1={st_auth1}"
    code1 = parse_qs(urlparse(hdr_auth1.get("location", "")).query).get("code", [""])[0]
    if not code1:
        return False, "missing_code1"

    st_bad_v, _, _ = _http_raw(
        base,
        "POST",
        "/oauth/token",
        body_bytes=urlencode(
            {
                "grant_type": "authorization_code",
                "code": code1,
                "client_id": client_id,
                "redirect_uri": cb_uri,
                "code_verifier": "wrong_" + secrets.token_urlsafe(40),
            }
        ).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if st_bad_v != 400:
        return False, f"bad_pkce={st_bad_v}"

    st_auth2, hdr_auth2, _ = _do_authorize(challenge, "st_ok", api_token)
    if st_auth2 != 302:
        return False, f"auth2={st_auth2}"
    loc2 = urlparse(hdr_auth2.get("location", ""))
    code2 = parse_qs(loc2.query).get("code", [""])[0]
    state2 = parse_qs(loc2.query).get("state", [""])[0]
    if not code2 or state2 != "st_ok":
        return False, f"bad_redirect2={hdr_auth2.get('location')}"

    st_tok, _, raw_tok = _http_raw(
        base,
        "POST",
        "/oauth/token",
        body_bytes=urlencode(
            {
                "grant_type": "authorization_code",
                "code": code2,
                "client_id": client_id,
                "redirect_uri": cb_uri,
                "code_verifier": verifier,
            }
        ).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if st_tok != 200:
        return False, f"token_exchange={st_tok} {raw_tok[:120]}"
    tok_obj = json.loads(raw_tok)
    access_tok = tok_obj.get("access_token", "")
    refresh_tok = tok_obj.get("refresh_token", "")
    if not access_tok.startswith("lagk_at_") or not refresh_tok.startswith("lagk_rt_"):
        return False, f"bad_token_shape={tok_obj}"

    st_ref, _, raw_ref = _http_raw(
        base,
        "POST",
        "/oauth/token",
        body_bytes=urlencode(
            {"grant_type": "refresh_token", "refresh_token": refresh_tok, "client_id": client_id}
        ).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if st_ref != 200:
        return False, f"refresh={st_ref}"
    new_access = json.loads(raw_ref).get("access_token", "")
    st_replay, _, _ = _http_raw(
        base,
        "POST",
        "/oauth/token",
        body_bytes=urlencode(
            {"grant_type": "refresh_token", "refresh_token": refresh_tok, "client_id": client_id}
        ).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if st_replay != 400:
        return False, f"refresh_replay={st_replay}"

    # 5. Streamable HTTP MCP calls using rotated OAuth access token + static Bearer token
    def _mcp(payload: dict, *, bearer: str = new_access, sid: str = "") -> tuple[int, dict[str, str], dict]:
        hdrs = {"Content-Type": "application/json", "Authorization": f"Bearer {bearer}"}
        if sid:
            hdrs["Mcp-Session-Id"] = sid
        st, h, r = _http_raw(base, "POST", "/mcp", body_bytes=json.dumps(payload).encode("utf-8"), headers=hdrs)
        try:
            parsed = json.loads(r) if r.strip() else {}
        except Exception:
            parsed = {"raw": r}
        return st, h, parsed

    st_i, hdr_i, b_i = _mcp({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
    sid = hdr_i.get("mcp-session-id", "")
    if st_i != 200 or not sid or b_i.get("result", {}).get("protocolVersion") != "2025-03-26":
        return False, f"init={st_i} sid={sid} body={b_i}"

    st_n, _, _ = _mcp({"jsonrpc": "2.0", "method": "notifications/initialized"}, sid=sid)
    if st_n != 202:
        return False, f"notif={st_n}"

    # Stale session ID tolerance (never drops with 'session not found' after restart)
    # and unsafe session ID characters are dropped rather than echoed.
    st_bad_sid, hdr_bad_sid, _ = _mcp({"jsonrpc": "2.0", "id": 19, "method": "ping"}, sid="bad sid; injected=1")
    if st_bad_sid != 200 or hdr_bad_sid.get("mcp-session-id", ""):
        return False, f"unsafe_sid_echoed={hdr_bad_sid.get('mcp-session-id')}"

    st_l, _, b_l = _mcp({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, sid="lagk_mcp_stale_session_id")
    tools = b_l.get("result", {}).get("tools", [])
    tool_names = {t.get("name") for t in tools}
    required_default_tools = {
        "workspace_spec", "files_list", "files_search", "files_read", "files_read_image",
        "files_patch", "files_write", "files_move", "files_delete",
        "exec_tool", "job_submit", "job_status", "job_list", "job_cancel",
    }
    if st_l != 200 or not required_default_tools.issubset(tool_names) or "shell_exec" in tool_names:
        return False, f"tools_list={st_l} count={len(tools)} names={sorted(tool_names)}"

    # Opt-in shell_exec must be rejected by default (ALLOW_SHELL=0)
    st_sh0, _, b_sh0 = _mcp(
        {"jsonrpc": "2.0", "id": 21, "method": "tools/call", "params": {"name": "shell_exec", "arguments": {"command": "echo nope"}}},
        sid=sid,
    )
    if st_sh0 != 200 or b_sh0.get("result", {}).get("isError") is not True:
        return False, f"default_shell_not_blocked={st_sh0} {b_sh0}"

    st_s, _, b_s = _mcp(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "files_search", "arguments": {"pattern": "http://example.com", "path": "."}},
        },
        sid=sid,
    )
    res_s = b_s.get("result", {})
    if st_s != 200 or res_s.get("isError") is True or "http://example.com" not in json.dumps(res_s):
        return False, f"mcp_search={st_s} {res_s}"

    # Write -> Patch -> Read via MCP + verify OAuth token redaction
    mcp_probe = "_lagk_mcp_probe.txt"
    try:
        st_w, _, b_w = _mcp(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "files_write", "arguments": {"path": mcp_probe, "content": f"hello=before\noauth={new_access}\n", "overwrite": True}},
            },
            sid=sid,
        )
        if st_w != 200 or b_w.get("result", {}).get("isError") is True:
            return False, f"mcp_write={st_w} {b_w}"
        st_p, _, b_p = _mcp(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "files_patch", "arguments": {"path": mcp_probe, "edits": [{"target": "hello=before", "replacement": "hello=after"}]}},
            },
            sid=sid,
        )
        if st_p != 200 or b_p.get("result", {}).get("isError") is True:
            return False, f"mcp_patch={st_p} {b_p}"
        st_r, _, b_r = _mcp(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "files_read", "arguments": {"path": mcp_probe, "start_line": 1, "end_line": 10}},
            },
            sid=sid,
        )
        read_dump = json.dumps(b_r)
        if st_r != 200 or "hello=after" not in read_dump or new_access in read_dump or "[REDACTED_SECRET]" not in read_dump:
            return False, f"mcp_read_redact={st_r} {read_dump[:180]}"
    finally:
        (workspace_root / mcp_probe).unlink(missing_ok=True)

    # Multimodal files_read_image (valid PNG + fake PNG rejection + escape block)
    png_bytes = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
    img_ok_name = "_lagk_mcp_img_ok.png"
    img_bad_name = "_lagk_mcp_img_fake.png"
    try:
        (workspace_root / img_ok_name).write_bytes(png_bytes)
        (workspace_root / img_bad_name).write_text("not a real png", encoding="utf-8")
        st_img, _, b_img = _mcp(
            {"jsonrpc": "2.0", "id": 61, "method": "tools/call", "params": {"name": "files_read_image", "arguments": {"path": img_ok_name}}},
            sid=sid,
        )
        img_res = b_img.get("result", {})
        img_content = img_res.get("content") or []
        img_blocks = [c for c in img_content if isinstance(c, dict) and c.get("type") == "image"]
        txt_blocks = [c for c in img_content if isinstance(c, dict) and c.get("type") == "text"]
        if (
            st_img != 200
            or img_res.get("isError") is True
            or len(img_blocks) != 1
            or img_blocks[0].get("mimeType") != "image/png"
            or base64.b64decode(img_blocks[0].get("data", "")) != png_bytes
            or not txt_blocks
            or "data_base64" in txt_blocks[0].get("text", "")
        ):
            return False, f"mcp_read_image_ok={st_img} {img_res}"

        st_fimg, _, b_fimg = _mcp(
            {"jsonrpc": "2.0", "id": 62, "method": "tools/call", "params": {"name": "files_read_image", "arguments": {"path": img_bad_name}}},
            sid=sid,
        )
        if st_fimg != 200 or b_fimg.get("result", {}).get("isError") is not True:
            return False, f"mcp_fake_image_not_blocked={st_fimg} {b_fimg}"

        st_eimg, _, b_eimg = _mcp(
            {"jsonrpc": "2.0", "id": 63, "method": "tools/call", "params": {"name": "files_read_image", "arguments": {"path": "../home/gateway.env"}}},
            sid=sid,
        )
        if st_eimg != 200 or b_eimg.get("result", {}).get("isError") is not True:
            return False, f"mcp_image_escape_not_blocked={st_eimg} {b_eimg}"
    finally:
        (workspace_root / img_ok_name).unlink(missing_ok=True)
        (workspace_root / img_bad_name).unlink(missing_ok=True)

    # files_move & files_delete (move -> refuse non-empty dir delete -> delete file -> delete empty dir -> protect AGENTS.md/.env)
    mv_src = "_lagk_mcp_move_src.txt"
    mv_dir = "_lagk_mcp_move_dir"
    mv_dst = f"{mv_dir}/moved.txt"
    try:
        (workspace_root / mv_src).write_text("move_probe\n", encoding="utf-8")
        st_mv, _, b_mv = _mcp(
            {"jsonrpc": "2.0", "id": 64, "method": "tools/call", "params": {"name": "files_move", "arguments": {"src": mv_src, "dst": mv_dst}}},
            sid=sid,
        )
        if st_mv != 200 or b_mv.get("result", {}).get("isError") is True or (workspace_root / mv_src).exists() or not (workspace_root / mv_dst).is_file():
            return False, f"mcp_move={st_mv} {b_mv}"

        st_dne, _, b_dne = _mcp(
            {"jsonrpc": "2.0", "id": 65, "method": "tools/call", "params": {"name": "files_delete", "arguments": {"path": mv_dir, "allow_empty_dir": True}}},
            sid=sid,
        )
        if st_dne != 200 or b_dne.get("result", {}).get("isError") is not True:
            return False, f"mcp_delete_nonempty_dir_not_blocked={st_dne} {b_dne}"

        st_df, _, b_df = _mcp(
            {"jsonrpc": "2.0", "id": 66, "method": "tools/call", "params": {"name": "files_delete", "arguments": {"path": mv_dst}}},
            sid=sid,
        )
        if st_df != 200 or b_df.get("result", {}).get("isError") is True or (workspace_root / mv_dst).exists():
            return False, f"mcp_delete_file={st_df} {b_df}"

        st_de, _, b_de = _mcp(
            {"jsonrpc": "2.0", "id": 67, "method": "tools/call", "params": {"name": "files_delete", "arguments": {"path": mv_dir, "allow_empty_dir": True}}},
            sid=sid,
        )
        if st_de != 200 or b_de.get("result", {}).get("isError") is True or (workspace_root / mv_dir).exists():
            return False, f"mcp_delete_empty_dir={st_de} {b_de}"

        st_da, _, b_da = _mcp(
            {"jsonrpc": "2.0", "id": 68, "method": "tools/call", "params": {"name": "files_delete", "arguments": {"path": "AGENTS.md"}}},
            sid=sid,
        )
        st_denv, _, b_denv = _mcp(
            {"jsonrpc": "2.0", "id": 69, "method": "tools/call", "params": {"name": "files_delete", "arguments": {"path": "sample-repo/.env"}}},
            sid=sid,
        )
        if b_da.get("result", {}).get("isError") is not True or b_denv.get("result", {}).get("isError") is not True:
            return False, f"mcp_delete_protected_not_blocked agents={b_da} env={b_denv}"
    finally:
        (workspace_root / mv_src).unlink(missing_ok=True)
        shutil.rmtree(workspace_root / mv_dir, ignore_errors=True)

    # Workspace jail enforced via MCP
    st_esc, _, b_esc = _mcp(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "files_read", "arguments": {"path": "../home/gateway.env"}},
        },
        sid=sid,
    )
    if st_esc != 200 or b_esc.get("result", {}).get("isError") is not True:
        return False, f"mcp_escape_not_blocked={st_esc} {b_esc}"

    # Static Bearer token also works directly on /mcp
    st_st, _, b_st = _mcp(
        {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "workspace_spec", "arguments": {}}},
        bearer=api_token,
    )
    if st_st != 200 or b_st.get("result", {}).get("isError") is True:
        return False, f"mcp_static_bearer={st_st} {b_st}"

    # Async job roundtrip through MCP (job_submit -> job_status)
    st_j, _, b_j = _mcp(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "job_submit", "arguments": {"tool": "session_sync", "args": ["list", "--json"]}},
        },
        sid=sid,
    )
    jid = (b_j.get("result", {}).get("structuredContent") or {}).get("job_id", "")
    if st_j != 200 or not jid:
        return False, f"mcp_job_submit={st_j} {b_j}"
    jstate = ""
    for _ in range(30):
        st_js, _, b_js = _mcp(
            {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "job_status", "arguments": {"job_id": jid}}},
            sid=sid,
        )
        jstate = ((b_js.get("result", {}).get("structuredContent") or {}).get("job") or {}).get("status", "")
        if jstate in ("succeeded", "failed", "timed_out", "cancelled"):
            break
        time.sleep(0.2)
    if jstate != "succeeded":
        return False, f"mcp_job_status={jstate}"

    return True, f"401+meta+dcr+pkce+refresh+14tools+image+move_del+write_patch_redact+jail+static+job({jid})"


def _check_opt_in_shell_mode(workspace_root: Path) -> tuple[bool, str]:
    """Verify opt-in TASK_GATEWAY_ALLOW_SHELL=1 mode (sync shell_exec + async job_submit(tool='shell') + env isolation + redaction + cwd jail)."""
    with tempfile.TemporaryDirectory(prefix="lagk_shell_optin_") as td:
        home = Path(td) / "home"
        (home / "state").mkdir(parents=True, exist_ok=True)
        (home / "logs").mkdir(parents=True, exist_ok=True)
        tok = secrets.token_hex(32)
        port = _free_port()
        env_file = home / "gateway.env"
        env_file.write_text(
            f"TASK_GATEWAY_TOKEN={tok}\n"
            f"TASK_GATEWAY_PORT={port}\n"
            f"TASK_GATEWAY_WORKSPACE_ROOT={workspace_root}\n"
            f"TASK_GATEWAY_ALLOW_SHELL=1\n"
            f"LAGK_HOME={home}\n",
            encoding="utf-8",
        )
        sub_env = {
            k: v
            for k, v in os.environ.items()
            if k.upper()
            not in (
                "TASK_GATEWAY_TOKEN",
                "TASK_GATEWAY_WORKSPACE_ROOT",
                "TASK_GATEWAY_PORT",
                "TASK_GATEWAY_ALLOW_SHELL",
                "LAGK_HOME",
                "LAGK_ENV_FILE",
                "TASK_GATEWAY_TRUSTED_PROXY_HOPS",
            )
        }
        sub_env["LAGK_HOME"] = str(home)
        sub_env["LAGK_ENV_FILE"] = str(env_file)
        sub_env["TASK_GATEWAY_PORT"] = str(port)
        sub_env["TASK_GATEWAY_WORKSPACE_ROOT"] = str(workspace_root)
        sub_env["TASK_GATEWAY_ALLOW_SHELL"] = "1"

        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(
                [sys.executable, str(GATEWAY_DIR / "task_gateway.py")],
                cwd=str(home),
                env=sub_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
            )
            base = f"http://127.0.0.1:{port}"
            if not _wait_health(base):
                return False, "opt-in shell gateway failed to start"

            st_spec, spec_b, _ = _req(base, tok, "GET", "/v1/spec")
            if (
                st_spec != 200
                or spec_b.get("allow_shell") is not True
                or "shell" not in (spec_b.get("allowed_tools") or [])
                or "shell_exec" not in (spec_b.get("mcp_tools") or [])
            ):
                return False, f"spec={st_spec}/{spec_b.get('allow_shell')}"

            # OAuth consent page must explicitly disclose Opt-in Power Mode when enabled
            cb_uri = "https://client.example/shell/cb"
            st_dcr, _, raw_dcr = _http_raw(
                base,
                "POST",
                "/oauth/register",
                body_bytes=json.dumps({"client_name": "Shell Consent Test", "redirect_uris": [cb_uri]}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            if st_dcr != 201:
                return False, f"dcr={st_dcr}"
            cid = json.loads(raw_dcr)["client_id"]
            challenge = base64.urlsafe_b64encode(hashlib.sha256(b"shell_verifier_000000000000000000000000000000000").digest()).rstrip(b"=").decode("ascii")
            q = urlencode(
                {
                    "response_type": "code",
                    "client_id": cid,
                    "redirect_uri": cb_uri,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "sh_state",
                    "scope": "mcp:tools",
                }
            )
            st_cg, _, html_cg = _http_raw(base, "GET", f"/oauth/authorize?{q}")
            if st_cg != 200 or "TASK_GATEWAY_ALLOW_SHELL=1" not in html_cg:
                return False, f"consent_missing_shell_disclosure={st_cg}"

            def _mcp(payload: dict) -> tuple[int, dict]:
                st, _, raw = _http_raw(
                    base,
                    "POST",
                    "/mcp",
                    body_bytes=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
                    timeout=25.0,
                )
                return st, (json.loads(raw) if raw.strip() else {})

            st_l, b_l = _mcp({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
            tools = b_l.get("result", {}).get("tools", [])
            tmap = {t.get("name"): t for t in tools}
            job_enum = ((tmap.get("job_submit") or {}).get("inputSchema") or {}).get("properties", {}).get("tool", {}).get("enum", [])
            if st_l != 200 or len(tools) != 15 or "shell_exec" not in tmap or "shell" not in job_enum:
                return False, f"tools_list={st_l} count={len(tools)} job_enum={job_enum}"

            # Sync shell_exec + env isolation + secret redaction
            py_snippet = "import os; print('SHELL_OK_42', 'ENV_CLEAN' if 'TASK_GATEWAY_TOKEN' not in os.environ else 'ENV_LEAK', 'sk-proj-abcdefghijklmnopqrstuvwxyz123456')"
            cmd = f'& "{sys.executable}" -c "{py_snippet}"' if os.name == "nt" else f'"{sys.executable}" -c "{py_snippet}"'
            st_sh, b_sh = _mcp(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "shell_exec", "arguments": {"command": cmd, "cwd": "sample-repo"}}}
            )
            sh_res = b_sh.get("result", {})
            sh_sc = sh_res.get("structuredContent") or {}
            sh_out = sh_sc.get("stdout", "")
            if (
                st_sh != 200
                or sh_res.get("isError") is True
                or sh_sc.get("exit_code") != 0
                or "SHELL_OK_42" not in sh_out
                or "ENV_CLEAN" not in sh_out
                or "ENV_LEAK" in sh_out
                or "sk-proj-abcdefghijklmnopqrstuvwxyz123456" in sh_out
                or "[REDACTED_SECRET]" not in sh_out
            ):
                return False, f"shell_exec_failed={st_sh} {sh_res}"

            # cwd escape must still be blocked even with ALLOW_SHELL=1
            st_esc, b_esc = _mcp(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "shell_exec", "arguments": {"command": "echo hi", "cwd": ".."}}}
            )
            if st_esc != 200 or b_esc.get("result", {}).get("isError") is not True:
                return False, f"shell_cwd_escape_not_blocked={st_esc} {b_esc}"

            # Async job_submit(tool='shell') roundtrip
            st_j, b_j = _mcp(
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "job_submit", "arguments": {"tool": "shell", "args": ["echo ASYNC_SHELL_OK_99"], "cwd": "."}}}
            )
            jid = (b_j.get("result", {}).get("structuredContent") or {}).get("job_id", "")
            if st_j != 200 or not jid:
                return False, f"async_shell_submit={st_j} {b_j}"
            jobj: dict = {}
            for _ in range(75):
                _, b_js = _mcp({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "job_status", "arguments": {"job_id": jid}}})
                jobj = (b_js.get("result", {}).get("structuredContent") or {}).get("job") or {}
                if jobj.get("status") in ("succeeded", "failed", "timed_out", "cancelled"):
                    break
                time.sleep(0.2)
            if jobj.get("status") != "succeeded" or "ASYNC_SHELL_OK_99" not in (jobj.get("stdout") or ""):
                return False, f"async_shell_status={jobj}"

            return True, f"spec+consent_disclosure+15tools+env_clean+redact+cwd_jail+async_job({jid})"
        finally:
            if proc is not None:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, creationflags=CREATE_NO_WINDOW)
                else:
                    proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)


def _check_rg_shim(shim_exe: Path) -> tuple[bool, str]:
    real_rg = cfg.find_real_rg(shim_exe.parent)
    if not real_rg:
        return False, "real rg not found"

    def _parse_lines(stdout: str) -> tuple[bool, list[dict], int]:
        lines = stdout.splitlines()
        if not lines:
            return False, [], 0
        max_len = max(len(x) for x in lines)
        objs: list[dict] = []
        for ln in lines:
            try:
                obj = json.loads(ln)
            except json.JSONDecodeError:
                return False, [], max_len
            if not isinstance(obj, dict) or not obj.get("type"):
                return False, [], max_len
            objs.append(obj)
        return True, objs, max_len

    with tempfile.TemporaryDirectory(prefix="lagk_shim_test_") as td:
        root = Path(td)
        # 1. 120 KB match line
        huge = root / "huge.json"
        huge.write_text('{"needle":"hit","pad":"' + ("a" * 120000) + '"}\n', encoding="utf-8")

        # 2. 120 KB context line (line 1 matches, line 2 is 120 KB context)
        ctx_file = root / "ctx.txt"
        ctx_file.write_text("hit_marker\n" + ("b" * 120000) + "\n", encoding="utf-8")

        # 3. 120 KB non-UTF-8 binary/Latin-1 match line (emits "lines":{"bytes":...})
        bin_file = root / "bin_huge.dat"
        bin_file.write_bytes(b"needle_\xff\xfe_" + (b"c" * 120000) + b"\n")

        # Test PATH-based resolution (WITHOUT LAGK_REAL_RG_PATH) with forward-slash self-dir on PATH!
        env_path = os.environ.copy()
        env_path.pop("LAGK_REAL_RG_PATH", None)
        env_path.pop("LAGK_RG_SHIM_DEPTH", None)
        fwd_self_dir = shim_exe.parent.as_posix()
        real_rg_dir = str(Path(real_rg).parent)
        env_path["PATH"] = f'{fwd_self_dir};"{real_rg_dir}";{env_path.get("PATH", "")}'

        p1 = subprocess.run(
            [str(shim_exe), "--json", "needle", str(huge)],
            env=env_path,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            creationflags=CREATE_NO_WINDOW,
        )
        ok1, objs1, max1 = _parse_lines(p1.stdout)
        if p1.returncode != 0 or not ok1 or not (0 < max1 < 4096) or not any(o.get("type") == "match" for o in objs1):
            return False, f"match_120kb failed rc={p1.returncode} ok={ok1} max={max1}"

        p2 = subprocess.run(
            [str(shim_exe), "--json", "-C", "1", "hit_marker", str(ctx_file)],
            env=env_path,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            creationflags=CREATE_NO_WINDOW,
        )
        ok2, objs2, max2 = _parse_lines(p2.stdout)
        if p2.returncode != 0 or not ok2 or not (0 < max2 < 4096) or not any(o.get("type") == "context" for o in objs2):
            return False, f"context_120kb failed rc={p2.returncode} ok={ok2} max={max2}"

        p3 = subprocess.run(
            [str(shim_exe), "--json", "-a", "needle_", str(bin_file)],
            env=env_path,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            creationflags=CREATE_NO_WINDOW,
        )
        ok3, objs3, max3 = _parse_lines(p3.stdout)
        bytes_matches = [o for o in objs3 if o.get("type") == "match" and isinstance((o.get("data") or {}).get("lines"), dict) and "bytes" in o["data"]["lines"]]
        b64_ok = False
        if bytes_matches:
            try:
                base64.b64decode(bytes_matches[0]["data"]["lines"]["bytes"], validate=True)
                b64_ok = True
            except Exception:
                b64_ok = False
        if p3.returncode != 0 or not ok3 or not (0 < max3 < 4096) or not b64_ok:
            return False, f"bytes_120kb failed rc={p3.returncode} ok={ok3} max={max3} b64={b64_ok}"

        return True, f"match={max1}B ctx={max2}B bytes={max3}B path_self_skip=ok"


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Verify GemBridge security & endpoints")
    parser.add_argument("--home", default="", help="Control-plane home dir (default: ~/.local-agent-gateway)")
    parser.add_argument("--spawn-temp", action="store_true", help="Spawn a fully isolated temporary gateway instance")
    parser.add_argument(
        "--public-url",
        default="",
        help="Optional live public HTTPS URL to probe (Tailscale Funnel or Cloudflare Quick Tunnel)",
    )
    args = parser.parse_args(argv)

    orig_home = Path(args.home).expanduser().resolve() if args.home else cfg.resolve_home()
    shim_exe = orig_home / "bin" / "rg.exe"

    temp_ctx: tempfile.TemporaryDirectory | None = None
    proc: subprocess.Popen | None = None
    stderr_log: Path | None = None
    is_temp = bool(args.spawn_temp)

    try:
        if is_temp:
            # Fully isolated throwaway home, workspace, and 64-hex token (never mutates live DB or user workspace).
            temp_ctx = tempfile.TemporaryDirectory(prefix="lagk_verify_")
            tmp_root = Path(temp_ctx.name)
            home_dir = tmp_root / "home"
            workspace_root = tmp_root / "workspace"
            (home_dir / "state").mkdir(parents=True, exist_ok=True)
            (home_dir / "logs").mkdir(parents=True, exist_ok=True)
            workspace_root.mkdir(parents=True, exist_ok=True)
            _setup_temp_workspace(workspace_root)

            token = secrets.token_hex(32)
            port = _free_port()
            env_file = home_dir / "gateway.env"
            env_file.write_text(
                f"TASK_GATEWAY_TOKEN={token}\n"
                f"TASK_GATEWAY_PORT={port}\n"
                f"TASK_GATEWAY_WORKSPACE_ROOT={workspace_root}\n"
                f"LAGK_HOME={home_dir}\n",
                encoding="utf-8",
            )
            stderr_log = home_dir / "logs" / "verify_stderr.log"

            sub_env = {
                k: v
                for k, v in os.environ.items()
                if k.upper()
                not in (
                    "TASK_GATEWAY_TOKEN",
                    "TASK_GATEWAY_WORKSPACE_ROOT",
                    "TASK_GATEWAY_PORT",
                    "TASK_GATEWAY_ALLOW_SHELL",
                    "LAGK_HOME",
                    "LAGK_ENV_FILE",
                    "TASK_GATEWAY_TRUSTED_PROXY_HOPS",
                )
            }
            sub_env["LAGK_HOME"] = str(home_dir)
            sub_env["LAGK_ENV_FILE"] = str(env_file)
            sub_env["TASK_GATEWAY_PORT"] = str(port)
            sub_env["TASK_GATEWAY_WORKSPACE_ROOT"] = str(workspace_root)

            stderr_fh = stderr_log.open("wb")
            try:
                proc = subprocess.Popen(
                    [sys.executable, str(GATEWAY_DIR / "task_gateway.py")],
                    cwd=str(home_dir),
                    env=sub_env,
                    stdout=stderr_fh,
                    stderr=stderr_fh,
                    creationflags=CREATE_NO_WINDOW,
                )
            finally:
                stderr_fh.close()

            if not _wait_health(f"http://127.0.0.1:{port}"):
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                diag = stderr_log.read_text(encoding="utf-8", errors="replace").strip()[-800:] if stderr_log.is_file() else ""
                raise SystemExit(f"[ERROR] Temporary task_gateway.py failed to start.\n{diag}")
        else:
            home_dir = orig_home
            env_file = home_dir / "gateway.env"
            if not env_file.is_file():
                raise SystemExit(f"[ERROR] Missing {env_file}. Run `python init.py` first.")
            env_map = cfg.parse_env_file(env_file)
            token = env_map.get("TASK_GATEWAY_TOKEN", "").strip()
            ws_raw = env_map.get("TASK_GATEWAY_WORKSPACE_ROOT", "").strip() or os.environ.get("TASK_GATEWAY_WORKSPACE_ROOT", "").strip()
            if not ws_raw:
                raise SystemExit(f"[ERROR] Missing TASK_GATEWAY_WORKSPACE_ROOT in {env_file}")
            workspace_root = Path(ws_raw).expanduser().resolve()
            port = int(env_map.get("TASK_GATEWAY_PORT", "8787"))

        base = f"http://127.0.0.1:{port}"
        results: list[tuple[str, bool, str]] = []

        def check(name: str, cond: bool, detail: str = "") -> None:
            results.append((name, cond, detail))
            print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" :: {detail}" if detail else ""))

        # --- 1. Auth & /health ---
        st, body, _ = _req(base, token, "GET", "/health", auth=False)
        check("health_unauth_200", st == 200 and body.get("authenticated") is False, f"status={st}")
        st, _, _ = _req(base, token, "GET", "/health", auth=True, token_override="invalid_bearer_token_for_verify_0000")
        check("health_bad_bearer_401", st == 401, f"status={st}")
        st, body, _ = _req(base, token, "GET", "/health", auth=True)
        check("health_auth_200", st == 200 and body.get("authenticated") is True, f"status={st}")
        st, _, _ = _req(base, token, "GET", "/v1/spec", auth=False)
        check("spec_unauth_401", st == 401, f"status={st}")
        st, body, raw = _req(base, token, "GET", "/v1/spec", auth=True)
        expected_tools = 11 if body.get("allow_shell") else 10
        check(
            "spec_auth_200",
            st == 200 and len(body.get("allowed_tools") or []) == expected_tools and token not in raw and (not is_temp or body.get("allow_shell") is False),
            f"tools={len(body.get('allowed_tools') or [])} allow_shell={body.get('allow_shell')}",
        )

        # --- 2. Workspace jail & path protection ---
        st, _, _ = _req(base, token, "POST", "/v1/files/read", {"path": "../gateway.env"})
        check("workspace_escape_dotdot_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/files/read", {"path": str(env_file)})
        check("workspace_escape_abs_env_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/files/write", {"path": "AGENTS.md", "content": "x", "overwrite": True})
        check("workspace_protect_agents_md_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/files/write", {"path": "ACTIVE_SESSIONS.md", "content": "x", "overwrite": True})
        check("workspace_protect_board_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/files/write", {"path": ".git/hooks/pre-commit", "content": "#!/bin/sh\n", "overwrite": True})
        check("workspace_protect_git_hooks_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/files/write", {"path": "NOEXIST.key.", "content": "x", "overwrite": True})
        check("workspace_trailing_dot_sensitive_403", st == 403, f"status={st}")

        # --- 3. Allowlist & git / rg / runner hardening ---
        st, _, _ = _req(base, token, "POST", "/v1/exec", {"tool": "powershell", "args": ["whoami"]})
        check("exec_forbidden_shell_403", st == 403, f"status={st}")
        if is_temp:
            st_sh_rest, _, _ = _req(base, token, "POST", "/v1/shell", {"command": "echo no"})
            st_sh_job, _, _ = _req(base, token, "POST", "/jobs", {"tool": "shell", "args": ["echo no"]})
            check("shell_disabled_by_default_403", st_sh_rest == 403 and st_sh_job == 403, f"rest={st_sh_rest} job={st_sh_job}")
        st, _, _ = _req(base, token, "POST", "/v1/exec", {"tool": "git", "args": ["push", "--force"]})
        check("exec_forbidden_git_push_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/exec", {"tool": "git", "args": ["-C", "..", "status"]})
        check("exec_git_dash_c_outside_403", st == 403, f"status={st}")
        st1, _, _ = _req(base, token, "POST", "/v1/exec", {"tool": "git", "args": ["diff", "--no-index", "--", str(env_file), "AGENTS.md"]})
        st2, _, _ = _req(base, token, "POST", "/v1/exec", {"tool": "git", "args": ["diff", str(env_file), "AGENTS.md"]})
        check("exec_git_diff_external_403", st1 == 403 and st2 == 403, f"no_index={st1} implicit={st2}")
        show_req = {"tool": "git", "args": ["show", "--no-patch", f"--output={home_dir / 'pwn.txt'}", "HEAD"]}
        if is_temp:
            show_req["cwd"] = "sample-repo"
        st, _, _ = _req(base, token, "POST", "/v1/exec", show_req)
        check("exec_git_show_output_403", st == 403, f"status={st}")

        st, _, _ = _req(base, token, "POST", "/v1/exec", {"tool": "rg", "args": ["needle", "/etc/hosts"]})
        check("exec_rg_leading_slash_403", st == 403, f"status={st}")

        runner_probes = [
            ("go_test", ["test", "-toolexec=whoami"]),
            ("cargo_check", ["check", "--config", 'build.rustc-wrapper="whoami"']),
            ("pytest", ["--override-ini=addopts=-s"]),
            ("npm_test", ["test", "--prefix=.."]),
            ("bun_test", ["test", "--preload=../x.js"]),
            ("python_check", ["unittest", "discover", "-s", ".."]),
        ]
        runner_statuses = {t: _req(base, token, "POST", "/v1/exec", {"tool": t, "args": a})[0] for t, a in runner_probes}
        check("exec_runner_dangerous_flags_403", all(s == 403 for s in runner_statuses.values()), str(runner_statuses))

        st, body, _ = _req(base, token, "POST", "/v1/exec", {"tool": "session_sync", "args": ["list", "--json"]})
        check("exec_session_sync_200", st == 200 and body.get("exit_code") == 0, f"status={st} rc={body.get('exit_code')}")
        st, _, _ = _req(base, token, "POST", "/v1/exec", {"tool": "session_sync", "args": ["report", "s_verify01", "--file", str(env_file)]})
        check("exec_session_sync_file_outside_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/exec", {"tool": "wt", "args": ["list", ".."]})
        check("exec_wt_outside_403", st == 403, f"status={st}")

        # --- 4. Temp-fixture positive UX & nested-secret exclusion checks ---
        if is_temp:
            st, body, _ = _req(base, token, "POST", "/v1/exec", {"tool": "git", "args": ["-C", "sample-repo", "status"]})
            check("exec_git_dash_c_inside_200", st == 200 and body.get("exit_code") == 0, f"status={st} rc={body.get('exit_code')}")
            has_rg = bool(cfg.find_real_rg(orig_home / "bin"))
            st, body, raw_rg = _req(base, token, "POST", "/v1/exec", {"tool": "rg", "args": ["http://example.com", "sample-repo"]})
            if has_rg:
                check(
                    "exec_rg_colon_pattern_200",
                    st == 200 and body.get("exit_code") == 0 and "http://example.com" in (body.get("stdout") or ""),
                    f"status={st} rc={body.get('exit_code')}",
                )
            else:
                check(
                    "exec_rg_missing_hint_400",
                    st == 400 and "/v1/files/search" in raw_rg,
                    f"status={st} (rg not installed; fallback hint verified)",
                )
            st_hit, hit_body, hit_raw = _req(base, token, "POST", "/v1/files/search", {"pattern": "http://example.com", "path": "."})
            check(
                "files_search_positive_hit_200",
                st_hit == 200
                and hit_body.get("engine") in ("rg", "python")
                and hit_body.get("count", 0) >= 1
                and "http://example.com" in hit_raw,
                f"status={st_hit} engine={hit_body.get('engine')} count={hit_body.get('count')}",
            )
            st, body, raw = _req(base, token, "POST", "/v1/files/search", {"pattern": "LAGK_SENTINEL_", "path": ".", "glob": "*"})
            check(
                "files_search_excludes_git_and_env",
                st == 200
                and body.get("engine") in ("rg", "python")
                and "LAGK_SENTINEL_ENV_9911" not in raw
                and "LAGK_SENTINEL_GITCFG_9922" not in raw,
                f"status={st} engine={body.get('engine')} count={body.get('count')}",
            )
            ok_py, detail_py = _check_python_search_fallback(workspace_root)
            check("files_search_python_fallback_e2e", ok_py, detail_py)

        # --- 5. File write + secret redaction on read + cleanup ---
        probe_name = "_lagk_verify_probe.txt"
        probe_path = workspace_root / probe_name
        fake_pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----\n"
        # NEVER write a live production token to the user's real workspace; only include the throwaway token in --spawn-temp.
        probe_content = f"fake=sk-proj-abcdefghijklmnopqrstuvwxyz123456\n{fake_pem}"
        if is_temp:
            probe_content += f"tok={token}\n"
        try:
            st, _, _ = _req(
                base,
                token,
                "POST",
                "/v1/files/write",
                {"path": probe_name, "content": probe_content, "overwrite": True},
            )
            st2, rbody, rraw = _req(base, token, "POST", "/v1/files/read", {"path": probe_name, "start_line": 1, "end_line": 3})
            redacted_ok = (
                st == 200
                and st2 == 200
                and "sk-proj-abcdefghijklmnopqrstuvwxyz123456" not in rraw
                and "MIIEvQIBADAN" not in rraw
                and "[REDACTED_SECRET]" in rbody.get("content", "")
            )
            if is_temp:
                st3, rbody3, rraw3 = _req(base, token, "POST", "/v1/files/read", {"path": probe_name, "start_line": 1, "end_line": 20})
                redacted_ok = (
                    redacted_ok
                    and st3 == 200
                    and token not in rraw3
                    and "[REDACTED_GATEWAY_TOKEN]" in rbody3.get("content", "")
                )
            check("file_read_secret_redaction", redacted_ok, f"w={st} r={st2}")
        finally:
            probe_path.unlink(missing_ok=True)

        # --- 6. Async job roundtrip ---
        st, body, _ = _req(base, token, "POST", "/jobs", {"tool": "session_sync", "args": ["list", "--json"]})
        job_id = body.get("job_id", "")
        job_ok = False
        if st == 202 and job_id:
            for _ in range(30):
                jst, jbody, _ = _req(base, token, "GET", f"/jobs/{job_id}")
                if jst == 200 and (jbody.get("job") or {}).get("status") == "succeeded":
                    job_ok = True
                    break
                time.sleep(0.2)
        check("async_job_roundtrip_succeeded", job_ok, f"job_id={job_id}")

        # --- 7. Placeholder token startup gate ---
        ok_ph, detail_ph = _check_placeholder_token_rejected()
        check("placeholder_token_rejected", ok_ph, detail_ph)

        # --- 7b. Native MCP Streamable HTTP + OAuth 2.1 PKCE / DCR E2E ---
        if is_temp:
            ok_mcp, detail_mcp = _check_mcp_and_oauth(base, token, workspace_root)
            check("mcp_streamable_http_and_oauth_pkce_e2e", ok_mcp, detail_mcp)
            ok_sh, detail_sh = _check_opt_in_shell_mode(workspace_root)
            check("opt_in_shell_mode_e2e", ok_sh, detail_sh)

        # --- 8. Rightmost XFF spoof 429 + throttled valid-token recovery ---
        test_client_ip = "203.0.113.9"
        for i in range(10):
            _req(
                base,
                token,
                "GET",
                "/v1/spec",
                auth=True,
                token_override=f"bad_token_attempt_{i:02d}_000000000000",
                extra_headers={"X-Forwarded-For": f"198.51.100.{i + 1}, {test_client_ip}"},
            )
        st_429, _, _ = _req(
            base,
            token,
            "GET",
            "/v1/spec",
            auth=True,
            token_override="bad_token_attempt_11_000000000000",
            extra_headers={"X-Forwarded-For": f"198.51.100.99, {test_client_ip}"},
        )
        time.sleep(2.1)
        st_rec, _, _ = _req(
            base,
            token,
            "GET",
            "/v1/spec",
            auth=True,
            extra_headers={"X-Forwarded-For": test_client_ip},
        )
        check("auth_xff_spoof_429_and_recovery", st_429 == 429 and st_rec == 200, f"spoof={st_429} recovery={st_rec}")

        # --- 9. Native Windows rg.exe shim 120 KB JSON guard ---
        if sys.platform == "win32" and shim_exe.is_file():
            ok_shim, detail_shim = _check_rg_shim(shim_exe)
            check("native_rg_shim_120kb_json_guard", ok_shim, detail_shim)

        # --- 10. Optional live Tailscale Funnel probe ---
        if args.public_url:
            pub = args.public_url.rstrip("/")
            st, body, _ = _req(pub, token, "GET", "/health", auth=True)
            check("public_funnel_health_200", st == 200 and body.get("authenticated") is True, f"url={pub}")
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
        if temp_ctx is not None:
            temp_ctx.cleanup()

    passed = sum(1 for _, ok, _ in results if ok)
    print(f"\nSUMMARY: {passed}/{len(results)} PASSED")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
