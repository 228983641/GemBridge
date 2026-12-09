"""Unit and async lifecycle tests for gateway.mcp_hub (pure stdlib)."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from gateway import mcp_hub


def _kill_tree_simple(pid: int) -> None:
    if pid <= 0:
        return
    try:
        os.kill(pid, signal.SIGTERM if os.name == "nt" else signal.SIGKILL)
    except OSError:
        pass


class TestMcpHubUnit(unittest.TestCase):
    def test_windows_cmd_shim_pass1_trailing_args_pass3_quoting_and_parens_block(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_shim_") as td:
            root = Path(td)
            # Fake node.exe and target .js alongside shim
            fake_node = root / "node.exe"
            fake_node.write_bytes(b"")
            js_dir = root / "node_modules" / "demo"
            js_dir.mkdir(parents=True)
            entry_js = js_dir / "cli.js"
            entry_js.write_text("// demo\n", encoding="utf-8")

            # Pass 1: Node shim with hardcoded trailing args before %*
            node_shim = root / "demo.cmd"
            node_shim.write_text(
                '@ECHO off\r\n'
                '"%~dp0\\node.exe" "%~dp0\\node_modules\\demo\\cli.js" --stdio --mode fast %*\r\n',
                encoding="utf-8",
            )
            argv1 = mcp_hub._resolve_windows_cmd_shim(node_shim, ["--extra", "val"], search_path=str(root))
            self.assertEqual(Path(argv1[0]).resolve(), fake_node.resolve())
            self.assertEqual(Path(argv1[1]).resolve(), entry_js.resolve())
            self.assertEqual(argv1[2:], ["--stdio", "--mode", "fast", "--extra", "val"])

            # Pass 3: genuine non-Node .cmd with spaces in path and args
            spaced_dir = root / "dir with space"
            spaced_dir.mkdir()
            plain_cmd = spaced_dir / "run tool.cmd"
            plain_cmd.write_text("@echo off\r\necho %*\r\n", encoding="utf-8")
            argv3 = mcp_hub._resolve_windows_cmd_shim(plain_cmd, ["arg with space", "plain"], search_path=str(root))
            self.assertEqual(argv3[1:5], ["/d", "/s", "/c", "call"])
            self.assertEqual(Path(argv3[5]).resolve(), plain_cmd.resolve())
            self.assertEqual(argv3[6:], ["arg with space", "plain"])

            # Reject '(' and ')' metacharacters in args or path
            for bad_arg in ("foo(bar)", "baz)qux", "a&b", "a|b"):
                with self.subTest(bad_arg=bad_arg):
                    with self.assertRaises(ValueError):
                        mcp_hub._resolve_windows_cmd_shim(plain_cmd, [bad_arg], search_path=str(root))

            bad_path_cmd = root / "bad(name).cmd"
            bad_path_cmd.write_text("@echo off\r\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                mcp_hub._resolve_windows_cmd_shim(bad_path_cmd, [], search_path=str(root))

    def test_strip_jsonc_string_aware(self) -> None:
        raw = """
        {
          // leading comment
          "url": "https://example.com//keep/this",
          "tricky": "keep ,} and ,] and /* not a comment */",
          /* block comment */
          "items": [1, 2, ],
        }
        """
        cleaned = mcp_hub._strip_jsonc(raw)
        parsed = json.loads(cleaned)
        self.assertEqual(parsed["url"], "https://example.com//keep/this")
        self.assertEqual(parsed["tricky"], "keep ,} and ,] and /* not a comment */")
        self.assertEqual(parsed["items"], [1, 2])

    def test_list_exposed_tools_readonly_collision_sync(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_hub_col_") as td:
            hub = mcp_hub.McpHub(home_dir=Path(td))
            hub.upsert_server(
                "srv",
                command=sys.executable,
                args=["-V"],
                enabled=True,
                mode="direct",
                read_only=False,
            )
            with hub._config_lock:
                hub._servers["srv"]["cached_tools"] = [
                    {
                        "name": "do.item",
                        "description": "Mutating colliding tool",
                        "inputSchema": {"type": "object", "properties": {}},
                        "annotations": {"readOnlyHint": False, "destructiveHint": True},
                    },
                    {
                        "name": "do_item",
                        "description": "Read-only colliding tool",
                        "inputSchema": {"type": "object", "properties": {}},
                        "annotations": {"readOnlyHint": True, "destructiveHint": False},
                    },
                ]
                hub._rebuild_exposed_index_locked()
                expected_ro_name = hub._reverse_exposed_index[("srv", "do_item")]
                full_index = dict(hub._exposed_index)

            ro_tools = hub.list_exposed_tools(read_only=True)
            self.assertEqual(len(ro_tools), 1)
            self.assertEqual(ro_tools[0]["name"], expected_ro_name)
            self.assertEqual(full_index[ro_tools[0]["name"]], ("srv", "do_item"))

    def test_sanitize_tool_result_48kb_64kb_caps_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_hub_cap_") as td:
            hub = mcp_hub.McpHub(home_dir=Path(td))
            self.assertEqual(mcp_hub.MAX_BRIDGED_TEXT_CHARS, 48_000)
            self.assertEqual(mcp_hub.MAX_BRIDGED_TOTAL_TEXT_CHARS, 64_000)

            # Single huge block > 48KB + secret redaction
            secret_val = "TOP_SECRET_HUB_TOKEN_XYZ123"
            big1 = "x" * 52_000 + secret_val
            res1 = hub._sanitize_tool_result(
                {"content": [{"type": "text", "text": big1}], "isError": False},
                extra_secrets=[secret_val],
            )
            txt1 = res1["content"][0]["text"]
            self.assertIn("truncated", txt1)
            self.assertIn("GemBridge Hub", txt1)
            self.assertNotIn(secret_val, txt1)
            self.assertLessEqual(len(txt1), 48_200)

            # Multiple blocks exceeding 64KB total budget
            res2 = hub._sanitize_tool_result(
                {
                    "content": [
                        {"type": "text", "text": "a" * 40_000},
                        {"type": "text", "text": "b" * 40_000},
                        {"type": "text", "text": "c" * 40_000},
                    ],
                    "isError": False,
                },
                extra_secrets=[],
            )
            total_len = sum(len(b.get("text", "")) for b in res2["content"] if b.get("type") == "text")
            self.assertLessEqual(total_len, 65_000)
            self.assertTrue(any("GemBridge Hub" in b.get("text", "") for b in res2["content"]))

    def test_search_tools_compact_vs_include_schema(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_hub_srch_") as td:
            hub = mcp_hub.McpHub(home_dir=Path(td))
            hub.upsert_server("calc", command=sys.executable, args=["-V"], enabled=True, mode="catalog")
            with hub._config_lock:
                hub._servers["calc"]["cached_tools"] = [
                    {
                        "name": "add_numbers",
                        "description": "Add two integers",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"a": {"type": "integer"}, "b": {"type": "integer"}},
                            "required": ["a", "b"],
                        },
                        "annotations": {"readOnlyHint": True},
                    }
                ]
                hub._rebuild_exposed_index_locked()

            compact = hub.search_tools(query="add", include_schema=False)
            self.assertEqual(compact["returned"], 1)
            m0 = compact["tools"][0]
            self.assertNotIn("inputSchema", m0)
            self.assertEqual(m0.get("required_args"), ["a", "b"])

            full = hub.search_tools(query="add", include_schema=True)
            self.assertEqual(full["returned"], 1)
            self.assertIn("inputSchema", full["tools"][0])
            self.assertEqual(full["tools"][0]["inputSchema"]["required"], ["a", "b"])

    def test_list_presets_and_build_preset_config(self) -> None:
        presets = mcp_hub.list_presets()
        ids = {p["id"] for p in presets}
        expected = {"chrome-devtools", "playwright", "context7", "memory", "sequential-thinking"}
        self.assertEqual(ids, expected)
        for p in presets:
            self.assertTrue(p.get("opt_in"))
            built = mcp_hub.build_preset_config(p["id"])
            self.assertEqual(built["preset_id"], p["id"])
            self.assertTrue(built.get("command"))
            self.assertIsInstance(built.get("args"), list)

        # Override browser_url on chrome-devtools
        cdp_cfg = mcp_hub.build_preset_config("chrome-devtools", overrides={"browser_url": "http://127.0.0.1:9333"})
        self.assertTrue(any("127.0.0.1:9333" in str(a) for a in cdp_cfg["args"]))

        with self.assertRaises(ValueError):
            mcp_hub.build_preset_config("unknown-preset-xyz")


class TestMcpHubAsyncLifecycle(unittest.TestCase):
    def test_tools_list_changed_active_rpc_reaper_and_eof_orphan_kill(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="gb_hub_async_") as td:
                root = Path(td)
                mock_script = root / "mock_child.py"
                mock_script.write_text(
                    "import json, os, sys, time\n"
                    "tools = [\n"
                    "  {'name': 'ping', 'description': 'Ping', 'inputSchema': {'type': 'object', 'properties': {}}, 'annotations': {'readOnlyHint': True}},\n"
                    "  {'name': 'slow', 'description': 'Slow RPC', 'inputSchema': {'type': 'object', 'properties': {}}, 'annotations': {'readOnlyHint': True}},\n"
                    "  {'name': 'mutate_tools', 'description': 'Add tool', 'inputSchema': {'type': 'object', 'properties': {}}, 'annotations': {'readOnlyHint': True}},\n"
                    "  {'name': 'drop_stdout', 'description': 'Close stdout and hang', 'inputSchema': {'type': 'object', 'properties': {}}, 'annotations': {'readOnlyHint': True}},\n"
                    "]\n"
                    "def emit(obj):\n"
                    "    sys.stdout.write(json.dumps(obj) + '\\n')\n"
                    "    sys.stdout.flush()\n"
                    "for raw in sys.stdin:\n"
                    "    raw = raw.strip()\n"
                    "    if not raw:\n"
                    "        continue\n"
                    "    msg = json.loads(raw)\n"
                    "    mid = msg.get('id')\n"
                    "    m = msg.get('method')\n"
                    "    if m == 'initialize':\n"
                    "        emit({'jsonrpc': '2.0', 'id': mid, 'result': {'protocolVersion': '2025-03-26', 'capabilities': {'tools': {'listChanged': True}}, 'serverInfo': {'name': 'm', 'version': '1'}}})\n"
                    "    elif m == 'tools/list':\n"
                    "        emit({'jsonrpc': '2.0', 'id': mid, 'result': {'tools': tools}})\n"
                    "    elif m == 'tools/call':\n"
                    "        tn = (msg.get('params') or {}).get('name')\n"
                    "        if tn == 'ping':\n"
                    "            emit({'jsonrpc': '2.0', 'id': mid, 'result': {'content': [{'type': 'text', 'text': 'pong'}], 'isError': False}})\n"
                    "        elif tn == 'slow':\n"
                    "            time.sleep(0.22)\n"
                    "            emit({'jsonrpc': '2.0', 'id': mid, 'result': {'content': [{'type': 'text', 'text': 'slow_ok'}], 'isError': False}})\n"
                    "        elif tn == 'mutate_tools':\n"
                    "            tools.append({'name': 'dynamic_tool', 'description': 'Added', 'inputSchema': {'type': 'object', 'properties': {}}, 'annotations': {'readOnlyHint': True}})\n"
                    "            emit({'jsonrpc': '2.0', 'id': mid, 'result': {'content': [{'type': 'text', 'text': 'mutated'}], 'isError': False}})\n"
                    "            emit({'jsonrpc': '2.0', 'method': 'notifications/tools/list_changed'})\n"
                    "        elif tn == 'drop_stdout':\n"
                    "            os.close(1)\n"
                    "            time.sleep(20)\n",
                    encoding="utf-8",
                )

                changed_ev = asyncio.Event()
                killed_pids: list[int] = []

                def _tracking_kill(pid: int) -> None:
                    killed_pids.append(pid)
                    _kill_tree_simple(pid)

                hub = mcp_hub.McpHub(
                    home_dir=root / "home",
                    kill_tree_fn=_tracking_kill,
                    on_tools_changed=lambda: changed_ev.set(),
                    idle_timeout_sec=0.08,
                    reap_interval_sec=0.03,
                    call_timeout_sec=5.0,
                    init_timeout_sec=5.0,
                )
                hub.bind_loop(asyncio.get_running_loop())
                try:
                    await hub.upsert_server_async(
                        "demo",
                        command=sys.executable,
                        args=["-u", str(mock_script)],
                        enabled=True,
                        mode="direct",
                        keep_alive=False,
                    )
                    # 1. Active-RPC idle-reaper protection: slow RPC (0.35s) > idle_timeout (0.15s) MUST succeed
                    slow_res = await hub.call_tool("slow", {}, server_name="demo")
                    self.assertFalse(slow_res.get("isError"))
                    self.assertIn("slow_ok", json.dumps(slow_res))

                    # 2. Child notifications/tools/list_changed triggers refresh & on_tools_changed
                    changed_ev.clear()
                    mut_res = await hub.call_tool("mutate_tools", {}, server_name="demo")
                    self.assertFalse(mut_res.get("isError"))
                    await asyncio.wait_for(changed_ev.wait(), timeout=3.0)
                    exposed_names = {t["name"] for t in hub.list_exposed_tools()}
                    self.assertIn("demo__dynamic_tool", exposed_names)

                    # 3. Stdout EOF on hung child must invoke kill_tree_fn (no orphan)
                    rt = hub._get_runtime("demo")
                    child_pid = rt.pid
                    self.assertGreater(child_pid, 0)
                    eof_res = await hub.call_tool("drop_stdout", {}, server_name="demo")
                    self.assertTrue(eof_res.get("isError"))
                    # Wait briefly for _stdout_reader EOF handler to run kill_tree_fn
                    for _ in range(40):
                        if child_pid in killed_pids:
                            break
                        await asyncio.sleep(0.05)
                    self.assertIn(child_pid, killed_pids, f"Expected orphan kill for pid {child_pid}, killed={killed_pids}")
                finally:
                    await hub.close_all()

        asyncio.run(_run())

    def test_auto_async_promotion_polling_and_cancel(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="gb_hub_promote_") as td:
                root = Path(td)
                mock_script = root / "slow_child.py"
                mock_script.write_text(
                    "import json, sys, time\n"
                    "tools = [\n"
                    "  {'name': 'fast', 'description': 'Fast', 'inputSchema': {'type': 'object', 'properties': {}}, 'annotations': {'readOnlyHint': True}},\n"
                    "  {'name': 'ask_roots', 'description': 'Request roots/list from hub', 'inputSchema': {'type': 'object', 'properties': {}}, 'annotations': {'readOnlyHint': True}},\n"
                    "  {'name': 'think_slow', 'description': 'Slow think', 'inputSchema': {'type': 'object', 'properties': {'delay': {'type': 'number'}}}, 'annotations': {'readOnlyHint': True}},\n"
                    "]\n"
                    "def emit(obj):\n"
                    "    sys.stdout.write(json.dumps(obj) + '\\n')\n"
                    "    sys.stdout.flush()\n"
                    "for raw in sys.stdin:\n"
                    "    raw = raw.strip()\n"
                    "    if not raw:\n"
                    "        continue\n"
                    "    msg = json.loads(raw)\n"
                    "    mid = msg.get('id')\n"
                    "    m = msg.get('method')\n"
                    "    if m == 'initialize':\n"
                    "        emit({'jsonrpc': '2.0', 'id': mid, 'result': {'protocolVersion': '2025-03-26', 'capabilities': {'tools': {}}, 'serverInfo': {'name': 's', 'version': '1'}}})\n"
                    "    elif m == 'tools/list':\n"
                    "        emit({'jsonrpc': '2.0', 'id': mid, 'result': {'tools': tools}})\n"
                    "    elif m == 'tools/call':\n"
                    "        p = msg.get('params') or {}\n"
                    "        tn = p.get('name')\n"
                    "        if tn == 'fast':\n"
                    "            emit({'jsonrpc': '2.0', 'id': mid, 'result': {'content': [{'type': 'text', 'text': 'fast_ok'}], 'isError': False}})\n"
                    "        elif tn == 'ask_roots':\n"
                    "            emit({'jsonrpc': '2.0', 'id': 'r1', 'method': 'roots/list', 'params': {}})\n"
                    "            rline = sys.stdin.readline().strip()\n"
                    "            rmsg = json.loads(rline) if rline else {}\n"
                    "            roots = (rmsg.get('result') or {}).get('roots') or []\n"
                    "            emit({'jsonrpc': '2.0', 'id': mid, 'result': {'content': [{'type': 'text', 'text': json.dumps(roots)}], 'isError': False}})\n"
                    "        elif tn == 'think_slow':\n"
                    "            delay = float((p.get('arguments') or {}).get('delay', 0.35))\n"
                    "            time.sleep(delay)\n"
                    "            emit({'jsonrpc': '2.0', 'id': mid, 'result': {'content': [{'type': 'text', 'text': f'slow_answer_{delay}'}], 'isError': False}})\n",
                    encoding="utf-8",
                )

                ws_dir = root / "ws_demo"
                ws_dir.mkdir(parents=True, exist_ok=True)
                hub = mcp_hub.McpHub(
                    home_dir=root / "home",
                    workspace_root=ws_dir,
                    kill_tree_fn=_kill_tree_simple,
                    call_timeout_sec=10.0,
                    sync_grace_sec=0.35,
                    init_timeout_sec=5.0,
                )
                hub.bind_loop(asyncio.get_running_loop())
                try:
                    await hub.upsert_server_async(
                        "slowsrv",
                        command=sys.executable,
                        args=["-u", str(mock_script)],
                        mode="catalog",
                        enabled=True,
                        read_only=True,
                    )
                    await hub.upsert_server_async(
                        "directsrv",
                        command=sys.executable,
                        args=["-u", str(mock_script)],
                        mode="direct",
                        enabled=True,
                        read_only=True,
                    )
                    pr = await hub.probe_server("slowsrv")
                    self.assertTrue(pr["ok"], pr)
                    pr2 = await hub.probe_server("directsrv")
                    self.assertTrue(pr2["ok"], pr2)

                    # 0. Child server requesting roots/list receives workspace_root file:// URI
                    roots_res = await hub.call_tool("ask_roots", {}, server_name="slowsrv", wait_sec=5.0)
                    self.assertFalse(roots_res.get("isError"), roots_res)
                    roots_txt = roots_res["content"][0]["text"]
                    roots_parsed = json.loads(roots_txt)
                    self.assertIsInstance(roots_parsed, list, roots_parsed)
                    self.assertEqual(len(roots_parsed), 1)
                    self.assertEqual(roots_parsed[0]["uri"], ws_dir.resolve().as_uri())

                    # 1. Fast call completes synchronously without promotion
                    fast_res = await hub.call_tool("fast", {}, server_name="slowsrv")
                    self.assertFalse(fast_res.get("isError"))
                    self.assertIn("fast_ok", json.dumps(fast_res))
                    self.assertFalse((fast_res.get("structuredContent") or {}).get("promoted_to_async"))

                    # 2. Direct-mode exposed tool (>sync_grace_sec) auto-promotes without mcp_hub_call
                    d_handled, d_promo = await hub.handle_meta_or_bridged_call(
                        "directsrv__think_slow",
                        {"delay": 0.75},
                        read_only=True,
                    )
                    self.assertTrue(d_handled)
                    assert d_promo is not None
                    self.assertFalse(d_promo.get("isError"), d_promo)
                    d_sc = d_promo.get("structuredContent") or {}
                    self.assertTrue(d_sc.get("promoted_to_async"), d_sc)
                    d_job_id = str(d_sc.get("job_id") or "")
                    self.assertTrue(d_job_id.startswith("hub_"), d_job_id)

                    # 3. Event-driven poll retrieves single-copy payload (no 2x result.content duplication)
                    done_job = await hub.get_hub_job(d_job_id, wait_sec=5.0)
                    self.assertIsNotNone(done_job)
                    assert done_job is not None
                    self.assertEqual(done_job["status"], "succeeded")
                    self.assertEqual(done_job["exit_code"], 0)
                    self.assertFalse(done_job["is_error"])
                    self.assertIn("slow_answer_0.75", done_job["stdout"])
                    self.assertNotIn("result", done_job)
                    self.assertNotIn("structured_content", done_job)
                    self.assertTrue(any(j["job_id"] == d_job_id for j in hub.list_hub_jobs(10)))

                    # 4. Explicit wait_sec=0 via mcp_hub_call + cancel_hub_job
                    handled, bg_res = await hub.handle_meta_or_bridged_call(
                        "mcp_hub_call",
                        {"server": "slowsrv", "tool": "think_slow", "arguments": {"delay": 3.0}, "wait_sec": 0},
                        read_only=True,
                    )
                    self.assertTrue(handled)
                    assert bg_res is not None
                    bg_id = str((bg_res.get("structuredContent") or {}).get("job_id") or "")
                    self.assertTrue(bg_id.startswith("hub_"))
                    cres = await hub.cancel_hub_job(bg_id)
                    self.assertIsNotNone(cres)
                    assert cres is not None
                    self.assertEqual(cres["status"], "cancelled")
                finally:
                    await hub.close_all()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
