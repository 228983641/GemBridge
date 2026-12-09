#!/usr/bin/env python3
"""
v0.8.0 Unit + In-Process ASGI Integration Tests:
1. Smart test/build log compaction (pytest, unittest, go_test, cargo, tsc/npm, generic)
2. Atomic files_patch / files_patch_multi inline verify + rollback_on_fail (Power & Standard)
3. Streamable HTTP MCP 2025-11-25 notifications/progress streaming heartbeats
"""

from __future__ import annotations

import asyncio
import json
import secrets
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.task_gateway import create_app  # noqa: E402
from gateway.verify_and_compact import compact_command_output  # noqa: E402


async def _asgi_call(
    app: Any,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    query: str = "",
) -> tuple[int, dict[str, str], bytes]:
    body = b""
    hdrs = [(k.lower().encode("latin1"), v.encode("latin1")) for k, v in (headers or {}).items()]
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        if not any(k == b"content-type" for k, _ in hdrs):
            hdrs.append((b"content-type", b"application/json"))
        hdrs.append((b"content-length", str(len(body)).encode("latin1")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("latin1"),
        "query_string": query.encode("latin1"),
        "headers": hdrs,
        "client": ("127.0.0.1", 55443),
        "server": ("127.0.0.1", 8787),
    }
    sent = False
    status = 0
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        await asyncio.sleep(0.01)
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status
        if message["type"] == "http.response.start":
            status = int(message["status"])
            resp_headers.update(
                {k.decode("latin1").lower(): v.decode("latin1") for k, v in message.get("headers", [])}
            )
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    await app(scope, receive, send)
    return status, resp_headers, b"".join(chunks)


async def _shutdown_app(app: Any) -> None:
    ctx = getattr(app.state, "ctx", None)
    if ctx is not None:
        ctx.flush_and_close_log_handles()


class TestLogCompactor(unittest.TestCase):
    def test_pytest_pass_compacts_boilerplate(self) -> None:
        verbose = "\n".join(
            [
                "============================= test session starts =============================",
                "platform win32 -- Python 3.13.1, pytest-8.3.4",
                "rootdir: D:\\project",
                "configfile: pyproject.toml",
                "collected 42 items",
                "",
                *[f"tests/test_mod_{i}.py ....                                             [{i * 2}%]" for i in range(1, 25)],
                "============================== 42 passed in 3.12s ==============================",
            ]
        )
        res = compact_command_output(verbose, "", tool="pytest", exit_code=0)
        self.assertEqual(res["framework"], "pytest")
        self.assertTrue(res["compacted"])
        self.assertGreater(res["saved_pct"], 75.0)
        self.assertIn("42 passed in 3.12s", res["summary"])

    def test_pytest_failure_keeps_assertion_and_strips_site_packages(self) -> None:
        verbose = "\n".join(
            [
                "============================= test session starts =============================",
                "platform linux -- Python 3.12.0, pytest-8.3.4",
                "collected 10 items",
                "tests/test_calc.py ..F.......",
                "=================================== FAILURES ===================================",
                "_________________________________ test_divide __________________________________",
                "    def test_divide():",
                ">       assert divide(10, 2) == 6",
                "E       assert 5 == 6",
                "E        +  where 5 = divide(10, 2)",
                "tests/test_calc.py:14: AssertionError",
                "/usr/lib/python3.12/site-packages/_pytest/runner.py:341: in from_call",
                "    result = func()",
                "=========================== short test summary info ============================",
                "FAILED tests/test_calc.py::test_divide - assert 5 == 6",
                "========================= 1 failed, 9 passed in 0.42s ==========================",
            ]
        )
        res = compact_command_output(verbose, "", tool="pytest", exit_code=1)
        self.assertEqual(res["framework"], "pytest")
        self.assertIn("FAILED tests/test_calc.py::test_divide", res["summary"])
        self.assertIn("assert 5 == 6", res["summary"])
        self.assertNotIn("site-packages", res["summary"])

    def test_generic_compactor_preserves_short_text_and_valid_json(self) -> None:
        # 1) Pretty-printed JSON payload (e.g. session_sync list --json) must stay valid JSON
        payload = [
            {"id": f"s_20261209_{i:02d}", "repo": "local-agent-gateway-kit", "status": "active", "note": f"item {i}"}
            for i in range(6)
        ]
        pretty_json = json.dumps(payload, indent=2, ensure_ascii=False)
        self.assertGreater(len(pretty_json), 500)
        res_j = compact_command_output(pretty_json, "", tool="session_sync", exit_code=0, max_chars=4000)
        self.assertEqual(res_j["framework"], "generic")
        self.assertEqual(json.loads(res_j["summary"]), payload)

        # 2) Short healthy multi-line non-JSON generic output must NOT be chopped to last 10 lines
        short_lines = "\n".join(f"line_{i:02d}: ok" for i in range(1, 21))
        res_s = compact_command_output(short_lines, "", tool="git", exit_code=0, max_chars=4000)
        self.assertFalse(res_s["compacted"])
        self.assertEqual(res_s["summary"], short_lines)

        # 3) Oversized JSON exceeding max_chars gets explicit truncation marker instead of silent bottom lines
        big_json = json.dumps([{"i": i, "v": "x" * 60} for i in range(40)])
        res_big = compact_command_output(big_json, "", tool="session_sync", exit_code=0, max_chars=400)
        self.assertTrue(res_big["compacted"])
        self.assertIn("[json truncated:", res_big["summary"])

    def test_cargo_and_go_and_tsc_compaction(self) -> None:
        cargo_log = "\n".join(
            [f"   Compiling crate_{i} v0.1.{i}" for i in range(40)]
            + [
                "error[E0425]: cannot find value `foo` in this scope",
                " --> src/main.rs:12:5",
                "12 |     foo();",
                "error: could not compile `demo` due to 1 previous error",
            ]
        )
        c_res = compact_command_output(cargo_log, "", tool="cargo_check", exit_code=1)
        self.assertEqual(c_res["framework"], "cargo")
        self.assertNotIn("Compiling crate_0", c_res["summary"])
        self.assertIn("error[E0425]", c_res["summary"])
        self.assertGreater(c_res["saved_pct"], 50.0)

        go_log = "=== RUN   TestAdd\n    add_test.go:18: got 3 want 4\n--- FAIL: TestAdd (0.00s)\nFAIL\texample.com/pkg\t0.012s\n"
        g_res = compact_command_output(go_log, "", tool="go_test", exit_code=1)
        self.assertEqual(g_res["framework"], "go_test")
        self.assertIn("--- FAIL: TestAdd", g_res["summary"])
        self.assertIn("add_test.go:18", g_res["summary"])

        tsc_log = "\x1b[31msrc/app.ts(42,9): error TS2322: Type 'string' is not assignable to type 'number'.\x1b[0m\n"
        t_res = compact_command_output(tsc_log, "", tool="npm_test", exit_code=1)
        self.assertEqual(t_res["framework"], "tsc")
        self.assertIn("error TS2322", t_res["summary"])
        self.assertNotIn("\x1b[", t_res["summary"])


class TestV080InlineVerifyAndProgress(unittest.TestCase):
    def _make_env(self, root: Path, *, profile: str = "power") -> tuple[Any, Path, dict[str, str]]:
        home = root / f"home_{profile}"
        ws = root / f"ws_{profile}"
        home.mkdir(parents=True, exist_ok=True)
        ws.mkdir(parents=True, exist_ok=True)
        tok = secrets.token_hex(32)
        app = create_app(
            home_dir=home,
            env_overrides={
                "TASK_GATEWAY_TOKEN": tok,
                "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                "TASK_GATEWAY_SECURITY_PROFILE": profile,
            },
        )
        auth = {"Authorization": f"Bearer {tok}"}
        return app, ws, auth

    def test_files_patch_inline_verify_pass_fail_and_auto_rollback(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="gb_v080_verify_") as td:
                app, ws, auth = self._make_env(Path(td), profile="power")
                try:
                    mod_file = ws / "calc.py"
                    mod_file.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")

                    # 1) Passing inline verify (structured dict)
                    st, _, raw = await _asgi_call(
                        app,
                        "POST",
                        "/v1/files/patch",
                        headers=auth,
                        json_body={
                            "path": "calc.py",
                            "edits": [{"target": "return a + b", "replacement": "return int(a) + int(b)"}],
                            "verify": {"tool": "python_check", "args": ["py_compile", "calc.py"]},
                        },
                    )
                    data = json.loads(raw.decode("utf-8"))
                    self.assertEqual(st, 200, data)
                    self.assertTrue(data["ok"])
                    self.assertTrue(data["verify"]["ok"])
                    self.assertEqual(data["verify"]["exit_code"], 0)
                    self.assertFalse(data["rolled_back"])
                    self.assertIn("int(a) + int(b)", mod_file.read_text(encoding="utf-8"))

                    # 2) Failing inline verify WITH rollback_on_fail=True -> restores file atomically!
                    before_text = mod_file.read_text(encoding="utf-8")
                    st2, _, raw2 = await _asgi_call(
                        app,
                        "POST",
                        "/v1/files/patch",
                        headers=auth,
                        json_body={
                            "path": "calc.py",
                            "edits": [{"target": "return int(a) + int(b)", "replacement": "return (((broken syntax"}],
                            "verify": {"tool": "python_check", "args": ["py_compile", "calc.py"]},
                            "rollback_on_fail": True,
                        },
                    )
                    data2 = json.loads(raw2.decode("utf-8"))
                    self.assertEqual(st2, 200, data2)
                    self.assertFalse(data2["ok"])
                    self.assertTrue(data2["rolled_back"])
                    self.assertFalse(data2["patch_applied"])
                    self.assertFalse(data2["verify"]["ok"])
                    self.assertNotEqual(data2["verify"]["exit_code"], 0)
                    self.assertEqual(mod_file.read_text(encoding="utf-8"), before_text)

                    # 3) Multi-file patch + failing verify WITH rollback_on_fail=True reverts BOTH files
                    f_a = ws / "a.py"
                    f_b = ws / "b.py"
                    f_a.write_text("X = 1\n", encoding="utf-8")
                    f_b.write_text("Y = 2\n", encoding="utf-8")
                    st3, _, raw3 = await _asgi_call(
                        app,
                        "POST",
                        "/v1/files/patch_multi",
                        headers=auth,
                        json_body={
                            "files": [
                                {"path": "a.py", "edits": [{"target": "X = 1", "replacement": "X = 10"}]},
                                {"path": "b.py", "edits": [{"target": "Y = 2", "replacement": "Y = ???invalid"}]},
                            ],
                            "verify": {"tool": "python_check", "args": ["py_compile", "a.py", "b.py"]},
                            "rollback_on_fail": True,
                        },
                    )
                    data3 = json.loads(raw3.decode("utf-8"))
                    self.assertEqual(st3, 200, data3)
                    self.assertFalse(data3["ok"])
                    self.assertTrue(data3["rolled_back"])
                    self.assertEqual(f_a.read_text(encoding="utf-8"), "X = 1\n")
                    self.assertEqual(f_b.read_text(encoding="utf-8"), "Y = 2\n")
                finally:
                    await _shutdown_app(app)

        asyncio.run(_run())

    def test_standard_mode_verify_mapping_and_prevalidation_safety(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="gb_v080_std_") as td:
                app, ws, auth = self._make_env(Path(td), profile="standard")
                try:
                    mod = ws / "hello.py"
                    mod.write_text("MSG = 'hi'\n", encoding="utf-8")

                    # Safe string command maps cleanly to allowlisted python_check in Standard mode!
                    st, _, raw = await _asgi_call(
                        app,
                        "POST",
                        "/v1/files/patch",
                        headers=auth,
                        json_body={
                            "path": "hello.py",
                            "edits": [{"target": "'hi'", "replacement": "'hello'"}],
                            "verify": "python -m py_compile hello.py",
                        },
                    )
                    data = json.loads(raw.decode("utf-8"))
                    self.assertEqual(st, 200, data)
                    self.assertTrue(data["ok"])
                    self.assertTrue(data["verify"]["ok"])
                    self.assertEqual(data["verify"]["tool"], "python_check")

                    # Arbitrary shell metacharacters rejected 403 BEFORE mutating hello.py!
                    st_bad, _, raw_bad = await _asgi_call(
                        app,
                        "POST",
                        "/v1/files/patch",
                        headers=auth,
                        json_body={
                            "path": "hello.py",
                            "edits": [{"target": "'hello'", "replacement": "'mutated'"}],
                            "verify": "echo hacked; python -m py_compile hello.py",
                        },
                    )
                    self.assertEqual(st_bad, 403, raw_bad.decode("utf-8"))
                    self.assertEqual(mod.read_text(encoding="utf-8"), "MSG = 'hello'\n")

                    # Pure sleep rejected 400 BEFORE mutating hello.py!
                    st_slp, _, _ = await _asgi_call(
                        app,
                        "POST",
                        "/v1/files/patch",
                        headers=auth,
                        json_body={
                            "path": "hello.py",
                            "edits": [{"target": "'hello'", "replacement": "'mutated'"}],
                            "verify": "sleep 5",
                        },
                    )
                    self.assertEqual(st_slp, 400)
                    self.assertEqual(mod.read_text(encoding="utf-8"), "MSG = 'hello'\n")
                finally:
                    await _shutdown_app(app)

        asyncio.run(_run())

    def test_exec_and_jobs_compact_flag(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="gb_v080_cmp_") as td:
                app, ws, auth = self._make_env(Path(td), profile="standard")
                try:
                    test_f = ws / "test_sample.py"
                    test_f.write_text(
                        "import unittest\n\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(2+2, 4)\n",
                        encoding="utf-8",
                    )
                    st, _, raw = await _asgi_call(
                        app,
                        "POST",
                        "/v1/exec",
                        headers=auth,
                        json_body={
                            "tool": "python_check",
                            "args": ["unittest", "discover", "-s", ".", "-v"],
                            "compact": True,
                        },
                    )
                    data = json.loads(raw.decode("utf-8"))
                    self.assertEqual(st, 200, data)
                    self.assertTrue(data["ok"])
                    self.assertEqual(data["framework"], "unittest")
                    self.assertIn("OK", data["stdout"])

                    # Async job with wait_sec + compact=True
                    st_j, _, raw_j = await _asgi_call(
                        app,
                        "POST",
                        "/jobs",
                        headers=auth,
                        json_body={
                            "tool": "python_check",
                            "args": ["unittest", "discover", "-s", ".", "-v"],
                            "wait_sec": 10,
                            "compact": True,
                        },
                    )
                    dj = json.loads(raw_j.decode("utf-8"))
                    self.assertEqual(st_j, 200, dj)
                    self.assertEqual(dj["job"]["framework"], "unittest")
                    self.assertIn("OK", dj["job"]["stdout"])
                finally:
                    await _shutdown_app(app)

        asyncio.run(_run())

    def test_mcp_streamable_http_progress_notifications(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="gb_v080_sse_") as td:
                app, ws, auth = self._make_env(Path(td), profile="power")
                try:
                    # Script that takes ~0.35s so progress ticks fire cleanly at 0.08s interval
                    slow_py = ws / "slow_ok.py"
                    slow_py.write_text(
                        "import time, unittest\nclass S(unittest.TestCase):\n    def test_wait(self):\n        time.sleep(0.35)\n        self.assertTrue(True)\n",
                        encoding="utf-8",
                    )
                    mcp_hdrs = {
                        **auth,
                        "Accept": "application/json, text/event-stream",
                        "MCP-Protocol-Version": "2025-11-25",
                        "X-GemBridge-Progress-Interval": "0.08",
                    }
                    # 1) With progressToken -> streams SSE notifications/progress + final JSON-RPC result
                    st, hdrs, raw = await _asgi_call(
                        app,
                        "POST",
                        "/mcp",
                        headers=mcp_hdrs,
                        json_body={
                            "jsonrpc": "2.0",
                            "id": 42,
                            "method": "tools/call",
                            "params": {
                                "name": "exec_tool",
                                "arguments": {
                                    "tool": "python_check",
                                    "args": ["unittest", "discover", "-s", ".", "-p", "slow_ok.py"],
                                    "compact": True,
                                },
                                "_meta": {"progressToken": "pt_live_42"},
                            },
                        },
                    )
                    self.assertEqual(st, 200)
                    self.assertIn("text/event-stream", hdrs.get("content-type", ""))
                    text = raw.decode("utf-8")
                    events = []
                    for block in text.strip().split("\n\n"):
                        for ln in block.splitlines():
                            if ln.startswith("data: "):
                                events.append(json.loads(ln[6:]))

                    progress_frames = [e for e in events if e.get("method") == "notifications/progress"]
                    result_frames = [e for e in events if e.get("id") == 42]
                    self.assertGreaterEqual(len(progress_frames), 2, events)
                    self.assertEqual(progress_frames[0]["params"]["progressToken"], "pt_live_42")
                    self.assertEqual(progress_frames[0]["params"]["progress"], 1)
                    self.assertIn("exec_tool", progress_frames[0]["params"]["message"])
                    self.assertEqual(len(result_frames), 1, events)
                    tool_res = result_frames[0]["result"]
                    self.assertFalse(tool_res["isError"])
                    inner = json.loads(tool_res["content"][0]["text"])
                    self.assertTrue(inner["ok"])

                    # 2) Without progressToken -> stays standard application/json (backward compatible)
                    st2, hdrs2, raw2 = await _asgi_call(
                        app,
                        "POST",
                        "/mcp",
                        headers=mcp_hdrs,
                        json_body={
                            "jsonrpc": "2.0",
                            "id": 43,
                            "method": "tools/call",
                            "params": {
                                "name": "exec_tool",
                                "arguments": {"tool": "python_check", "args": ["py_compile", "slow_ok.py"]},
                            },
                        },
                    )
                    self.assertEqual(st2, 200)
                    self.assertIn("application/json", hdrs2.get("content-type", ""))
                    d2 = json.loads(raw2.decode("utf-8"))
                    self.assertEqual(d2["id"], 43)
                    self.assertFalse(d2["result"]["isError"])
                finally:
                    await _shutdown_app(app)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
