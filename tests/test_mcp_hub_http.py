"""Unit and async lifecycle tests for Remote Streamable HTTP MCP & OAuth 2.1 in gateway.mcp_hub."""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error

from gateway import local_ui, mcp_discovery, mcp_http_client, mcp_hub, ui_bridge


class _MockMcpState:
    def __init__(self, *, required_bearer: str = "", redirect_to: str = "") -> None:
        self.lock = threading.Lock()
        self.required_bearer = required_bearer
        self.redirect_to = redirect_to
        self.session_seq = 0
        self.active_session = ""
        self.expire_next_call_sid: str = ""
        self.delete_count = 0
        self.leak_hits = 0
        self.refresh_hits = 0
        self.seen_headers: list[dict[str, str]] = []
        self.seen_methods: list[str] = []


def _start_mock_server(state: _MockMcpState, *, refreshed_token: str = "") -> tuple[ThreadingHTTPServer, int]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_DELETE(self) -> None:  # noqa: N802
            with state.lock:
                state.delete_count += 1
                state.seen_methods.append("DELETE")
            self.send_response(204)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            raw_body = self.rfile.read(length) if length > 0 else b""
            hdrs_lower = {k.lower(): v for k, v in self.headers.items()}

            if self.path == "/leak":
                with state.lock:
                    state.leak_hits += 1
                self.send_response(200)
                self.end_headers()
                return

            if self.path == "/oauth/token":
                with state.lock:
                    state.refresh_hits += 1
                    if refreshed_token:
                        state.required_bearer = refreshed_token
                payload = {
                    "access_token": refreshed_token,
                    "refresh_token": "ref_next_" + secrets.token_hex(4),
                    "expires_in": 3600,
                    "token_type": "Bearer",
                }
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)
                return

            with state.lock:
                if state.redirect_to:
                    target = state.redirect_to
                    self.send_response(302)
                    self.send_header("Location", target)
                    self.end_headers()
                    return
                state.seen_headers.append(hdrs_lower)
                req_bearer = state.required_bearer

            if req_bearer:
                got_auth = hdrs_lower.get("authorization", "")
                if got_auth != f"Bearer {req_bearer}":
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Bearer realm="mock"')
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

            msg = json.loads(raw_body.decode("utf-8")) if raw_body else {}
            method = str(msg.get("method") or "")
            req_id = msg.get("id")
            with state.lock:
                state.seen_methods.append(method)

            if method == "initialize":
                with state.lock:
                    state.session_seq += 1
                    sid = f"sid-{state.session_seq}"
                    state.active_session = sid
                res = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "mock-http-mcp", "version": "1.0.0"},
                    },
                }
                self._send_json(200, res, extra_headers={"Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-03-26"})
                return

            if method == "notifications/initialized":
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            got_sid = hdrs_lower.get("mcp-session-id", "")
            with state.lock:
                expire_sid = state.expire_next_call_sid
                if method == "tools/call" and expire_sid and got_sid == expire_sid:
                    state.expire_next_call_sid = ""
                    should_404 = True
                else:
                    should_404 = False
            if should_404:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            if method == "tools/list":
                res = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tools": [
                            {
                                "name": "echo",
                                "description": "Read-only echo tool",
                                "annotations": {"readOnlyHint": True},
                                "inputSchema": {"type": "object", "properties": {"msg": {"type": "string"}, "sse": {"type": "boolean"}}},
                            },
                            {
                                "name": "mutate",
                                "description": "Mutating write tool",
                                "annotations": {"readOnlyHint": False},
                                "inputSchema": {"type": "object", "properties": {"val": {"type": "string"}}},
                            },
                        ]
                    },
                }
                self._send_json(200, res)
                return

            if method == "tools/call":
                params = msg.get("params") or {}
                t_name = str(params.get("name") or "")
                t_args = params.get("arguments") or {}
                out_text = f"{t_name}:{t_args.get('msg') or t_args.get('val') or 'ok'}|sid={got_sid}"
                rpc_obj = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": out_text}]},
                }
                if t_args.get("sse"):
                    # Emit SSE stream with unrelated notice event + final matching JSON-RPC result
                    notice = json.dumps({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 50}})
                    final = json.dumps(rpc_obj)
                    body = f": comment\nevent: message\ndata: {notice}\n\nevent: message\ndata: {final}\n\n".encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self._send_json(200, rpc_obj)
                return

            self._send_json(400, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Unknown method"}})

        def _send_json(self, code: int, obj: dict, *, extra_headers: dict[str, str] | None = None) -> None:
            encoded = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(encoded)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1]


class TestMcpHttpClientAndHub(unittest.TestCase):
    def test_url_and_header_validation(self) -> None:
        self.assertEqual(mcp_http_client.validate_http_url("https://mcp.monid.ai/v1"), "https://mcp.monid.ai/v1")
        self.assertEqual(mcp_http_client.validate_http_url("http://127.0.0.1:8787/mcp"), "http://127.0.0.1:8787/mcp")
        self.assertEqual(mcp_http_client.validate_http_url("http://localhost:9000/v1"), "http://localhost:9000/v1")
        self.assertEqual(mcp_http_client.validate_http_url("http://[::1]:9000/v1"), "http://[::1]:9000/v1")

        for bad_url in (
            "",
            "http://example.com/mcp",
            "https://user:pass@mcp.example.com/v1",
            "ftp://mcp.example.com/v1",
            "https://mcp.example.com/v1\r\nX-Test: 1",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ValueError):
                    mcp_http_client.validate_http_url(bad_url)

        hdrs = mcp_http_client.validate_http_headers({"X-Api-Key": "val1", "x-api-key": "val2"})
        self.assertEqual(hdrs, {"x-api-key": "val2"})

        for bad_hdrs in (
            {"Host": "evil.example"},
            {"Content-Length": "10"},
            {"Transfer-Encoding": "chunked"},
            {"Connection": "close"},
            {"X-Test": "abc\r\nInjected: 1"},
            {"Bad Header Name": "abc"},
        ):
            with self.subTest(bad_hdrs=bad_hdrs):
                with self.assertRaises(ValueError):
                    mcp_http_client.validate_http_headers(bad_hdrs)

    def test_cross_origin_redirect_blocked(self) -> None:
        hdr_secret = "tok_" + secrets.token_hex(6)
        state = _MockMcpState()
        srv, port = _start_mock_server(state)
        state.redirect_to = f"http://localhost:{port}/leak"
        try:
            res = mcp_http_client.send_http_jsonrpc(
                f"http://127.0.0.1:{port}/mcp",
                {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                headers={"Authorization": f"Bearer {hdr_secret}"},
            )
            self.assertEqual(res.status, 302)
            self.assertIn("Blocked cross-origin redirect", res.error_text)
            self.assertEqual(state.leak_hits, 0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_streamable_http_json_sse_session_expiry_redaction_and_gating(self) -> None:
        hdr_secret = "hdrsec_" + secrets.token_hex(6)
        state = _MockMcpState()
        srv, port = _start_mock_server(state)
        try:
            with tempfile.TemporaryDirectory(prefix="gb_http_hub_") as td:
                hub = mcp_hub.McpHub(home_dir=Path(td))
                up = hub.upsert_server(
                    "remote_demo",
                    transport="http",
                    url=f"http://127.0.0.1:{port}/mcp",
                    headers={"X-Custom-Key": hdr_secret},
                    mode="direct",
                    read_only=False,
                    enabled=True,
                )
                self.assertEqual(up["server"]["transport"], "http")
                self.assertEqual(up["server"]["header_keys"], ["X-Custom-Key"])
                self.assertNotIn(hdr_secret, json.dumps(up))

                async def _run() -> None:
                    try:
                        probed = await hub.probe_server("remote_demo")
                        self.assertTrue(probed["ok"])
                        self.assertEqual(probed["tool_count"], 2)

                        # Direct JSON call & secret redaction when echoed back
                        res_json = await hub.call_tool("remote_demo__echo", {"msg": f"hello_{hdr_secret}"})
                        text_json = res_json["content"][0]["text"]
                        self.assertNotIn(hdr_secret, text_json)
                        self.assertIn("[REDACTED_SECRET]", text_json)
                        with state.lock:
                            first_call_sid = state.active_session
                        self.assertIn(f"sid={first_call_sid}", text_json)

                        # SSE call parses matching JSON-RPC payload
                        res_sse = await hub.call_tool("remote_demo__echo", {"msg": "via_sse", "sse": True})
                        self.assertIn(f"echo:via_sse|sid={first_call_sid}", res_sse["content"][0]["text"])

                        # Write gating works on HTTP tools before hitting server
                        blocked = await hub.call_tool("remote_demo__mutate", {"val": "x"}, writes_paused=True)
                        self.assertTrue(blocked.get("isError"))
                        ro_ok = await hub.call_tool("remote_demo__echo", {"msg": "ro"}, writes_paused=True)
                        self.assertFalse(ro_ok.get("isError", False))

                        # 404 session expiry triggers transparent re-handshake -> fresh session id
                        with state.lock:
                            state.expire_next_call_sid = first_call_sid
                        res_re = await hub.call_tool("remote_demo__echo", {"msg": "after404"})
                        with state.lock:
                            re_sid = state.active_session
                        self.assertNotEqual(re_sid, first_call_sid)
                        self.assertIn(f"echo:after404|sid={re_sid}", res_re["content"][0]["text"])

                        # Catalog mode lookup & execution
                        hub.toggle_server("remote_demo", mode="catalog")
                        handled, cat_res = await hub.handle_meta_or_bridged_call(
                            "mcp_hub_call",
                            {"server": "remote_demo", "tool": "echo", "arguments": {"msg": "from_cat"}},
                        )
                        self.assertTrue(handled)
                        assert cat_res is not None
                        self.assertIn(f"echo:from_cat|sid={re_sid}", cat_res["content"][0]["text"])

                        await hub.stop_server("remote_demo")
                    finally:
                        await hub.close_all()

                asyncio.run(_run())
                self.assertGreaterEqual(state.delete_count, 1)
                self.assertEqual(state.seen_headers[0].get("x-custom-key"), hdr_secret)
                summary = hub.get_ui_summary()
                self.assertNotIn(hdr_secret, json.dumps(summary))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_oauth_401_auto_refresh_and_clear(self) -> None:
        tok_old = "oa_old_" + secrets.token_hex(6)
        tok_new = "oa_new_" + secrets.token_hex(6)
        rt_tok = "oar_" + secrets.token_hex(6)
        state = _MockMcpState(required_bearer=tok_new)
        srv, port = _start_mock_server(state, refreshed_token=tok_new)
        try:
            with tempfile.TemporaryDirectory(prefix="gb_http_oauth_") as td:
                hub = mcp_hub.McpHub(home_dir=Path(td))
                hub.upsert_server(
                    "oauth_srv",
                    transport="http",
                    url=f"http://127.0.0.1:{port}/mcp",
                    mode="direct",
                    read_only=True,
                    enabled=True,
                )
                hub._oauth_store.set_token_record(
                    "oauth_srv",
                    {
                        "url": f"http://127.0.0.1:{port}/mcp",
                        "resource": f"http://127.0.0.1:{port}/mcp",
                        "issuer": f"http://127.0.0.1:{port}",
                        "token_endpoint": f"http://127.0.0.1:{port}/oauth/token",
                        "client_id": "demo-client",
                        "access_token": tok_old,
                        "refresh_token": rt_tok,
                        "expires_at": time.time() + 3600,
                    },
                )

                async def _run() -> None:
                    try:
                        # Server rejects tok_old with 401 -> client refreshes to tok_new -> succeeds
                        probed = await hub.probe_server("oauth_srv")
                        self.assertTrue(probed["ok"])
                        self.assertEqual(state.refresh_hits, 1)

                        # Secret masking in get_ui_summary & tool output
                        summary = hub.get_ui_summary()
                        srv_info = summary["servers"][0]
                        self.assertTrue(srv_info["oauth_connected"])
                        self.assertNotIn(tok_new, json.dumps(summary))

                        echoed = await hub.call_tool("oauth_srv__echo", {"msg": tok_new})
                        self.assertNotIn(tok_new, echoed["content"][0]["text"])
                        self.assertIn("[REDACTED_SECRET]", echoed["content"][0]["text"])

                        cleared = await hub.clear_http_oauth("oauth_srv")
                        self.assertTrue(cleared["ok"])
                        self.assertTrue(cleared["cleared"])
                        self.assertFalse(cleared["server"]["oauth_connected"])
                    finally:
                        await hub.close_all()

                asyncio.run(_run())
        finally:
            srv.shutdown()
            srv.server_close()

    def test_upsert_json_discovery_and_local_ui_payload_variants(self) -> None:
        hdr_tok = "hdr_" + secrets.token_hex(6)
        with tempfile.TemporaryDirectory(prefix="gb_http_disc_") as td:
            home = Path(td) / "home"
            cursor_dir = home / ".cursor"
            cursor_dir.mkdir(parents=True)
            (cursor_dir / "mcp.json").write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "monid": {
                                "url": "https://mcp.monid.ai/v1",
                                "headers": {"Authorization": f"Bearer {hdr_tok}"},
                            },
                            "legacy_http": {
                                "serverUrl": "https://api.example.com/mcp",
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )

            discovered = mcp_discovery.discover_local_configs(user_home=home)
            self.assertEqual(len(discovered), 1)
            srvs = {s["name"]: s for s in discovered[0]["servers"]}
            self.assertEqual(srvs["monid"]["transport"], "http")
            self.assertEqual(srvs["monid"]["url"], "https://mcp.monid.ai/v1")
            self.assertEqual(srvs["monid"]["header_keys"], ["Authorization"])
            self.assertNotIn(hdr_tok, json.dumps(discovered))
            self.assertEqual(srvs["legacy_http"]["url"], "https://api.example.com/mcp")

            hub = mcp_hub.McpHub(home_dir=Path(td) / "gb", user_home=home)
            res = hub.upsert_from_json(
                {
                    "mcp_servers": {
                        "s_url": {"url": "https://one.example.com/mcp", "headers": {"X-Tok": hdr_tok}},
                        "s_http": {"httpUrl": "https://two.example.com/mcp"},
                    }
                }
            )
            self.assertTrue(res["ok"])
            names = {s["name"]: s for s in res["servers"]}
            self.assertEqual(names["s_url"]["transport"], "http")
            self.assertEqual(names["s_url"]["header_keys"], ["X-Tok"])
            self.assertEqual(names["s_http"]["url"], "https://two.example.com/mcp")

            single_obj, is_batch = local_ui._prepare_raw_hub_upsert_payload(
                json.dumps({"name": "monid", "url": "https://mcp.monid.ai/v1"}),
                req_mode="direct",
                req_ro=True,
            )
            self.assertFalse(is_batch)
            self.assertEqual(single_obj["mode"], "direct")
            self.assertTrue(single_obj["read_only"])
            self.assertFalse(single_obj["preserve_existing_headers"])

            bare_map, is_batch_2 = local_ui._prepare_raw_hub_upsert_payload(
                json.dumps({"monid": {"serverUrl": "https://mcp.monid.ai/v1"}})
            )
            self.assertTrue(is_batch_2)
            self.assertIn("monid", bare_map["mcpServers"])

    def test_oauth_origin_binding_ssrf_and_deadlock_free_cancel(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_http_sec_") as td:
            hub = mcp_hub.McpHub(home_dir=Path(td))
            tok_a = "oa_orgA_" + secrets.token_hex(6)
            hub.upsert_server(
                "srv_org",
                transport="http",
                url="https://server-a.example.com/mcp",
                mode="direct",
                enabled=True,
            )
            hub._oauth_store.set_token_record(
                "srv_org",
                {
                    "url": "https://server-a.example.com/mcp",
                    "access_token": tok_a,
                    "refresh_token": "r_" + secrets.token_hex(4),
                    "expires_at": time.time() + 3600,
                },
            )
            # Same origin ok
            self.assertTrue(hub._oauth_store.has_token("srv_org", expected_url="https://server-a.example.com/other"))
            self.assertEqual(hub._oauth_store.get_valid_access_token("srv_org", expected_url="https://server-a.example.com/v2"), tok_a)
            # Cross-origin rejected
            self.assertFalse(hub._oauth_store.has_token("srv_org", expected_url="https://server-b.example.com/mcp"))
            self.assertIsNone(hub._oauth_store.get_valid_access_token("srv_org", expected_url="https://server-b.example.com/mcp"))

            # Changing server URL clears stored OAuth credentials automatically
            hub.upsert_server(
                "srv_org",
                transport="http",
                url="https://server-b.example.com/mcp",
                mode="direct",
                enabled=True,
            )
            self.assertFalse(hub._oauth_store.has_token("srv_org"))

            # SSRF guard: remote HTTPS MCP server cannot point OAuth endpoints at loopback or metadata IPs
            with self.assertRaises(ValueError):
                mcp_http_client._validate_oauth_endpoint_url("http://127.0.0.1:8787/oauth/token", allow_loopback=False)
            with self.assertRaises(ValueError):
                mcp_http_client._validate_oauth_endpoint_url("https://169.254.169.254/latest/meta-data", allow_loopback=False)

            # Deadlock-free cancellation: start PKCE twice & clear while pending must return immediately
            fake_meta = {
                "issuer": "http://127.0.0.1:9999",
                "resource": "http://127.0.0.1:9999/mcp",
                "authorization_endpoint": "http://127.0.0.1:9999/authorize?prompt=consent",
                "token_endpoint": "http://127.0.0.1:9999/token",
                "registration_endpoint": "http://127.0.0.1:9999/register",
                "scopes": ["openid"],
                "allow_loopback": True,
            }
            with (
                mock.patch.object(mcp_http_client, "discover_oauth_metadata", return_value=fake_meta),
                mock.patch.object(mcp_http_client, "_http_post_json", return_value={"client_id": "cid-1"}),
            ):
                t0 = time.monotonic()
                res1 = hub._oauth_store.start_pkce_flow("pkce_test", "http://127.0.0.1:9999/mcp", timeout_sec=60.0)
                self.assertIn("prompt=consent&", res1["authorize_url"])
                res2 = hub._oauth_store.start_pkce_flow("pkce_test", "http://127.0.0.1:9999/mcp", timeout_sec=60.0)
                self.assertTrue(res2["ok"])
                cleared = hub._oauth_store.clear_server("pkce_test")
                self.assertFalse(cleared)  # no token stored yet, callback server cancelled cleanly
                hub._oauth_store.close_all()
                self.assertLess(time.monotonic() - t0, 3.0)

    def test_streaming_sse_early_return_and_notification_only_error(self) -> None:
        class SseHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                req_id = body.get("id")
                mode = (body.get("params") or {}).get("mode")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                if mode == "notify_only":
                    note = json.dumps({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}})
                    self.wfile.write(f"data: {note}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    return
                res_obj = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
                self.wfile.write(f"data: {res_obj}\n\n".encode("utf-8"))
                self.wfile.flush()
                # Deliberately keep socket open for 4s after sending result!
                time.sleep(4.0)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), SseHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        port = srv.server_address[1]
        try:
            t0 = time.monotonic()
            res = mcp_http_client.send_http_jsonrpc(
                f"http://127.0.0.1:{port}/mcp",
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"mode": "keepopen"}},
                timeout_sec=10.0,
            )
            elapsed = time.monotonic() - t0
            self.assertEqual(res.payload, {"jsonrpc": "2.0", "id": 7, "result": {"ok": True}})
            self.assertLess(elapsed, 2.0)

            with self.assertRaises(RuntimeError):
                mcp_http_client.send_http_jsonrpc(
                    f"http://127.0.0.1:{port}/mcp",
                    {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"mode": "notify_only"}},
                    timeout_sec=5.0,
                )
        finally:
            srv.shutdown()
            srv.server_close()

    def test_concurrent_401_single_flight_refresh_query_redaction_and_codex_headers(self) -> None:
        tok_old = "oa_sf_old_" + secrets.token_hex(6)
        tok_new = "oa_sf_new_" + secrets.token_hex(6)
        bearer_bare = "bearer_bare_" + secrets.token_hex(6)
        q_sec = "qsec_" + secrets.token_hex(6)
        state = _MockMcpState(required_bearer=tok_new)
        srv, port = _start_mock_server(state, refreshed_token=tok_new)
        try:
            with tempfile.TemporaryDirectory(prefix="gb_http_sf_") as td:
                hub = mcp_hub.McpHub(home_dir=Path(td))
                hub.upsert_server(
                    "sf_srv",
                    transport="http",
                    url=f"http://127.0.0.1:{port}/mcp?api_key={q_sec}",
                    headers={"X-Custom": f"Bearer {bearer_bare}"},
                    mode="direct",
                    read_only=True,
                    enabled=True,
                )
                # Summary URL masks query secret
                masked_srv = hub.get_ui_summary()["servers"][0]
                self.assertNotIn(q_sec, masked_srv["url"])
                self.assertIn("REDACTED_SECRET", masked_srv["url"])

                hub._oauth_store.set_token_record(
                    "sf_srv",
                    {
                        "url": f"http://127.0.0.1:{port}/mcp?api_key={q_sec}",
                        "resource": f"http://127.0.0.1:{port}/mcp",
                        "issuer": f"http://127.0.0.1:{port}",
                        "token_endpoint": f"http://127.0.0.1:{port}/oauth/token",
                        "client_id": "cid-sf",
                        "access_token": tok_old,
                        "refresh_token": "r_" + secrets.token_hex(6),
                        "expires_at": time.time() + 3600,
                    },
                )

                # Seed tools directly without probing so first calls run cold/401
                async def _run() -> None:
                    try:
                        # Two concurrent 401 refresh calls must execute only ONE /oauth/token refresh!
                        r1, r2 = await asyncio.gather(
                            hub.call_tool("echo", {"msg": f"a_{bearer_bare}"}, server_name="sf_srv"),
                            hub.call_tool("echo", {"msg": f"b_{q_sec}"}, server_name="sf_srv"),
                        )
                        self.assertFalse(r1.get("isError", False))
                        self.assertFalse(r2.get("isError", False))
                        self.assertEqual(state.refresh_hits, 1)
                        self.assertNotIn(bearer_bare, r1["content"][0]["text"])
                        self.assertNotIn(q_sec, r2["content"][0]["text"])

                        # Codex http_headers & streamable_http parsing
                        res_cx = hub.upsert_from_json(
                            {
                                "mcp_servers": {
                                    "codex_http": {
                                        "type": "streamable_http",
                                        "url": "https://mcp.example.com/v1",
                                        "http_headers": {"Authorization": f"Bearer {bearer_bare}"},
                                    }
                                }
                            }
                        )
                        self.assertEqual(res_cx["servers"][0]["transport"], "http")
                        self.assertEqual(res_cx["servers"][0]["header_keys"], ["Authorization"])
                    finally:
                        await hub.close_all()

                asyncio.run(_run())
        finally:
            srv.shutdown()
            srv.server_close()

    def test_ui_oauth_start_returns_502_on_discovery_error(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_ui_oauth_") as td:
            hub = mcp_hub.McpHub(home_dir=Path(td))
            hub.upsert_server("bad_oauth", transport="http", url="https://bad.example.invalid/mcp")
            ctx = mock.MagicMock(mcp_hub=hub)
            with mock.patch.object(hub, "start_http_oauth", side_effect=RuntimeError("no discovery")):
                res = asyncio.run(ui_bridge._ui_hub_oauth_start(ctx, "bad_oauth"))
            self.assertFalse(res["ok"])
            self.assertEqual(res["status_code"], 502)


if __name__ == "__main__":
    unittest.main()
