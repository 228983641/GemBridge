"""Regression tests for Wave 2 core reliability, OAuth isolation, buffer bounds, Windows decoding, and schema hints."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlencode, urlsplit

from gateway import cli, context, doctor, exec_policy, file_ops, jobs_store, mcp_server, task_gateway
from gateway.mcp import schemas


async def _asgi_req(
    app,
    method: str,
    path: str,
    *,
    query: str = "",
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    client_ip: str = "127.0.0.1",
) -> tuple[int, dict[str, str], bytes]:
    raw_headers: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:8787")]
    for k, v in (headers or {}).items():
        raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query.encode("ascii"),
        "headers": raw_headers,
        "client": (client_ip, 51234),
        "server": ("127.0.0.1", 8787),
    }
    sent = False

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    status = 0
    resp_hdrs: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(msg):
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
            resp_hdrs.update({k.decode("latin-1").lower(): v.decode("latin-1") for k, v in msg.get("headers", [])})
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body", b""))

    await app(scope, receive, send)
    return status, resp_hdrs, b"".join(chunks)


class TestCoreReliabilityAndWindows(unittest.TestCase):
    def test_scoped_oauth_revoke_preserves_other_clients_sse_and_sessions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_scoped_rev_") as td:
            api_tok = secrets.token_hex(32)
            store = mcp_server.OAuthStore(Path(td) / "oauth.db", api_tok)
            rt = mcp_server.MCPServerRuntime(
                oauth_store=store,
                workspace_root=Path(td),
                public_url_configured="",
                bind_port=8787,
                trusted_proxy_hops=0,
                api_token=api_tok,
                check_auth=lambda r: (True, None),
                record_auth_failure=lambda ip: None,
                is_ip_rate_limited=lambda ip: False,
                client_ip=lambda r: "127.0.0.1",
                audit_event=lambda *a: None,
                max_body_bytes=1024 * 1024,
                handlers={},
            )
            rt.bind_callbacks()
            c_a = store.register_client("ClientA", ["https://a.example/cb"])
            c_b = store.register_client("ClientB", ["https://b.example/cb"])
            ver = secrets.token_urlsafe(32)
            chal = base64.urlsafe_b64encode(hashlib.sha256(ver.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
            t_a = store.exchange_code(
                code=store.create_code(
                    client_id=c_a["client_id"],
                    redirect_uri="https://a.example/cb",
                    code_challenge=chal,
                    resource="",
                    scope="mcp:tools",
                    alias="a",
                ),
                client_id=c_a["client_id"],
                redirect_uri="https://a.example/cb",
                code_verifier=ver,
            )
            t_b = store.exchange_code(
                code=store.create_code(
                    client_id=c_b["client_id"],
                    redirect_uri="https://b.example/cb",
                    code_challenge=chal,
                    resource="",
                    scope="mcp:tools",
                    alias="b",
                ),
                client_id=c_b["client_id"],
                redirect_uri="https://b.example/cb",
                code_verifier=ver,
            )
            assert t_a and t_b
            info_a = store.resolve_access_token(t_a["access_token"])
            info_b = store.resolve_access_token(t_b["access_token"])
            assert info_a and info_b
            fam_a = info_a["family_id"]
            fam_b = info_b["family_id"]

            async def _run() -> None:
                q_a = rt.notify_hub.subscribe("sid-a", family_id=fam_a)
                q_b = rt.notify_hub.subscribe("sid-b", family_id=fam_b)
                assert q_a is not None and q_b is not None

                # Revoking fam_a closes ONLY q_a; q_b stays open and receives notifications!
                store.revoke_grant(fam_a)
                await asyncio.sleep(0)
                self.assertIsNone(q_a.get_nowait())
                self.assertTrue(q_b.empty())
                rt.notify_hub.notify_tools_changed()
                await asyncio.sleep(0)
                self.assertIn("notifications/tools/list_changed", q_b.get_nowait())

            asyncio.run(_run())

    def test_oauth_refresh_failures_do_not_lockout_and_valid_reauth_recovers_under_429(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_reauth_429_") as td:
            home = Path(td) / "home"
            ws = Path(td) / "ws"
            ws.mkdir(parents=True)
            api_tok = secrets.token_hex(32)
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": api_tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                    "TASK_GATEWAY_ALLOW_SETUP_UI": "0",
                },
            )
            ctx = app.state.ctx
            cli_reg = ctx.oauth_store.register_client("WebClient", ["https://claude.ai/api/mcp/auth_callback"])
            cid = cli_reg["client_id"]
            redir = "https://claude.ai/api/mcp/auth_callback"
            ver = secrets.token_urlsafe(32)
            chal = base64.urlsafe_b64encode(hashlib.sha256(ver.encode("ascii")).digest()).rstrip(b"=").decode("ascii")

            async def _run() -> None:
                # 1. 15 failed refresh_token calls must NOT trip IP rate limit
                for i in range(15):
                    st, _, _ = await _asgi_req(
                        app,
                        "POST",
                        "/oauth/token",
                        body=urlencode({"grant_type": "refresh_token", "client_id": cid, "refresh_token": f"dead_{i}"}).encode("utf-8"),
                        headers={"content-type": "application/x-www-form-urlencoded"},
                        client_ip="10.20.30.40",
                    )
                    self.assertEqual(st, 400)

                # 2. Simulate /mcp retry storm saturating auth_fails for same IP
                for _ in range(12):
                    st_mcp, _, _ = await _asgi_req(
                        app,
                        "POST",
                        "/mcp",
                        body=b"{}",
                        headers={"authorization": "Bearer wrong_tok", "content-type": "application/json"},
                        client_ip="10.20.30.40",
                    )
                self.assertIn(st_mcp, (401, 429))

                # 3. Interactive GET /oauth/authorize + POST with valid gateway_token must NOT 429-lockout user!
                q = urlencode({
                    "response_type": "code",
                    "client_id": cid,
                    "redirect_uri": redir,
                    "code_challenge": chal,
                    "code_challenge_method": "S256",
                    "state": "st123",
                })
                st_get, _, body_get = await _asgi_req(app, "GET", "/oauth/authorize", query=q, client_ip="10.20.30.40")
                self.assertEqual(st_get, 200)
                html_text = body_get.decode("utf-8")
                import re
                m_csrf = re.search(r'name="csrf"\s+value="([^"]+)"', html_text)
                assert m_csrf is not None

                form_body = urlencode({
                    "csrf": m_csrf.group(1),
                    "response_type": "code",
                    "client_id": cid,
                    "redirect_uri": redir,
                    "code_challenge": chal,
                    "code_challenge_method": "S256",
                    "state": "st123",
                    "gateway_token": api_tok,
                }).encode("utf-8")
                st_post, hdrs_post, _ = await _asgi_req(
                    app,
                    "POST",
                    "/oauth/authorize",
                    body=form_body,
                    headers={"content-type": "application/x-www-form-urlencoded"},
                    client_ip="10.20.30.40",
                )
                self.assertEqual(st_post, 302)
                code = parse_qs(urlsplit(hdrs_post["location"]).query)["code"][0]

                # 4. Authorization code exchange also succeeds despite prior /mcp 429 state
                st_tok, _, b_tok = await _asgi_req(
                    app,
                    "POST",
                    "/oauth/token",
                    body=urlencode({
                        "grant_type": "authorization_code",
                        "code": code,
                        "client_id": cid,
                        "redirect_uri": redir,
                        "code_verifier": ver,
                    }).encode("utf-8"),
                    headers={"content-type": "application/x-www-form-urlencoded"},
                    client_ip="10.20.30.40",
                )
                self.assertEqual(st_tok, 200)
                self.assertIn("access_token", json.loads(b_tok.decode("utf-8")))

            try:
                asyncio.run(_run())
            finally:
                ctx.flush_and_close_log_handles()

    def test_append_bounded_bytes_o1_and_utf8_safe_and_mixed_line_decoding(self) -> None:
        buf = bytearray()
        cjk_chunk = ("中文测试A" * 200 + "\n").encode("utf-8")  # multi-byte UTF-8
        for _ in range(20):
            exec_policy._append_bounded_bytes(buf, cjk_chunk, 4096)
            self.assertLessEqual(len(buf), 4096)
        # Must remain 100% valid UTF-8 with zero split multi-byte chars!
        decoded = bytes(buf).decode("utf-8", errors="strict")
        self.assertIn("中文测试A", decoded)

        mixed = "UTF8:正常中文输出\n".encode("utf-8") + "GBK:编码输出\n".encode("gb18030")
        out = exec_policy._decode_bytes(mixed)
        self.assertEqual(out, "UTF8:正常中文输出\nGBK:编码输出\n")

    def test_monotonic_job_offsets_past_32kb(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_job_off_") as td:
            home = Path(td) / "home"
            ws = Path(td) / "ws"
            ws.mkdir(parents=True)
            api_tok = secrets.token_hex(32)
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": api_tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                    "TASK_GATEWAY_ALLOW_SETUP_UI": "0",
                },
            )
            ctx = app.state.ctx
            tail_text = "A" * 24000 + "NEW_TAIL_LINE"
            jobs_store._db_exec(
                ctx,
                "INSERT INTO jobs (job_id, tool, args_json, cwd, status, stdout, stderr, truncated, created_at, timeout_sec, stdout_total_chars, stderr_total_chars) "
                "VALUES (?, 'shell', '[]', ?, 'running', ?, '', 1, 1.0, 60, ?, 0)",
                ("job_mono_1", str(ws), tail_text, 40000),
            )
            try:
                st, _, raw = asyncio.run(
                    _asgi_req(
                        app,
                        "GET",
                        "/jobs/job_mono_1",
                        query="stdout_offset=39980",
                        headers={"authorization": f"Bearer {api_tok}"},
                    )
                )
                self.assertEqual(st, 200)
                data = json.loads(raw.decode("utf-8"))
                job_obj = data.get("job") if "job" in data else data
                self.assertEqual(job_obj["stdout"], "AAAAAAANEW_TAIL_LINE")
                self.assertEqual(job_obj["stdout_next_offset"], 40000)
            finally:
                ctx.flush_and_close_log_handles()

    def test_lossless_files_patch_decode_doctor_funnel_and_schema_hints(self) -> None:
        with self.assertRaises(ValueError):
            file_ops._decode_file_preserving_meta(b"\xff\x80\xff\n")

        # Doctor Funnel false-positive prevention ("No serve config" vs active Funnel)
        st_ok = mock.MagicMock(returncode=0, stdout=json.dumps({"BackendState": "Running", "Self": {"DNSName": "pc.tailnet.ts.net."}}), stderr="")
        fn_noserve = mock.MagicMock(returncode=0, stdout="No serve config\n", stderr="")
        fn_active = mock.MagicMock(returncode=0, stdout="https://pc.tailnet.ts.net (Funnel on)\n|-- / proxy http://127.0.0.1:8787\n", stderr="")
        with mock.patch.object(doctor.shutil, "which", side_effect=lambda name: "tailscale" if name == "tailscale" else None):
            with mock.patch.object(doctor.subprocess, "run", side_effect=[st_ok, fn_noserve]):
                res1 = doctor._check_tunnels()
                self.assertFalse(res1["meta"]["tailscale"]["funnel_ready"])
            with mock.patch.object(doctor.subprocess, "run", side_effect=[st_ok, fn_active]):
                res2 = doctor._check_tunnels()
                self.assertTrue(res2["meta"]["tailscale"]["funnel_ready"])

        # Cli Funnel helper rejects "No serve config" too
        with (
            mock.patch.object(cli.shutil, "which", return_value="tailscale"),
            mock.patch.object(cli, "_detect_tailscale_url", return_value="https://pc.tailnet.ts.net"),
            mock.patch.object(cli.subprocess, "run", return_value=fn_noserve),
        ):
            self.assertFalse(cli._is_tailscale_funnel_available())

        # Schema annotations preserve declared destructiveHint in RW mode and force False in RO mode
        with tempfile.TemporaryDirectory(prefix="gb_schema_ann_") as td:
            api_tok = secrets.token_hex(32)
            store = mcp_server.OAuthStore(Path(td) / "oauth.db", api_tok)
            real_rt = mcp_server.MCPServerRuntime(
                oauth_store=store,
                workspace_root=Path(td),
                public_url_configured="",
                bind_port=8787,
                trusted_proxy_hops=0,
                api_token=api_tok,
                check_auth=lambda r: (True, None),
                record_auth_failure=lambda ip: None,
                is_ip_rate_limited=lambda ip: False,
                client_ip=lambda r: "127.0.0.1",
                audit_event=lambda *a: None,
                max_body_bytes=1024 * 1024,
                handlers={},
            )
            state_rw = {
                "read_only": False,
                "allow_shell": True,
                "allow_desktop_handoff": False,
                "builtin_memory_enabled": True,
                "disabled_toolsets": (),
                "max_output_chars": 32000,
            }
            rw_defs = {t["name"]: t for t in schemas.build_effective_tool_defs(real_rt, state_rw, effective_profile="power")}
            self.assertIs(rw_defs["files_patch"]["annotations"]["destructiveHint"], False)
            self.assertIs(rw_defs["exec_tool"]["annotations"]["destructiveHint"], True)
            ro_defs = {t["name"]: t for t in schemas.build_effective_tool_defs(real_rt, state_rw, effective_profile="readonly")}
            self.assertIs(ro_defs["exec_tool"]["annotations"]["destructiveHint"], False)


if __name__ == "__main__":
    unittest.main()
