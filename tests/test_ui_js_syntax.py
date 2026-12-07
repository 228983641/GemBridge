"""Unit tests for UI JS syntax, CSP script-src nonce matching, UI_CSRF, typography hygiene, and version sync."""

from __future__ import annotations

import asyncio
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib
import unittest

from starlette.applications import Starlette

import gateway
from gateway import local_ui


REPO_ROOT = Path(__file__).resolve().parent.parent
UI_ASSETS_DIR = REPO_ROOT / "gateway" / "ui_assets"


async def _asgi_get(app: Starlette, path: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
    raw_headers = [(b"host", b"127.0.0.1:8787")]
    for k, v in (headers or {}).items():
        raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": raw_headers,
        "client": ("127.0.0.1", 55555),
        "server": ("127.0.0.1", 8787),
    }

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    status = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(msg):
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
            for hk, hv in msg.get("headers", []):
                resp_headers[hk.decode("latin-1").lower()] = hv.decode("latin-1")
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body", b""))

    await app(scope, receive, send)
    return status, resp_headers, b"".join(chunks)


def _build_minimal_ui_app() -> Starlette:
    async def _noop_async(*_a, **_kw):
        return {"ok": True}

    routes = local_ui.build_local_ui_routes(
        bind_port=8787,
        api_token="unit_dummy_token_value_1234567890abcdef",
        get_overview=lambda: {"ok": True},
        set_writes_paused=lambda p: bool(p),
        cancel_job=_noop_async,
        revoke_all_oauth=lambda: 0,
        audit_event=lambda *_a, **_kw: None,
    )
    return Starlette(routes=routes)


class TestUiJsSyntaxAndSecurity(unittest.TestCase):
    def test_pyproject_version_matches_gateway_version(self) -> None:
        pyproject_path = REPO_ROOT / "pyproject.toml"
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        self.assertEqual(data["project"]["version"], gateway.__version__)

    def test_zero_em_dashes_in_ui_assets(self) -> None:
        files = sorted(UI_ASSETS_DIR.iterdir())
        self.assertGreaterEqual(len(files), 4)
        for f in files:
            if not f.is_file():
                continue
            text = f.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, f"Unexpected em-dash found in {f.name}")

    def test_rendered_ui_csp_nonce_and_ui_csrf(self) -> None:
        app = _build_minimal_ui_app()
        st1, hdr1, body1 = asyncio.run(_asgi_get(app, "/ui"))
        st2, hdr2, _body2 = asyncio.run(_asgi_get(app, "/ui"))
        self.assertEqual(st1, 200)
        self.assertEqual(st2, 200)

        html = body1.decode("utf-8")
        csp1 = hdr1.get("content-security-policy", "")
        csp2 = hdr2.get("content-security-policy", "")

        m_script_src = re.search(r"script-src\s+([^;]+)", csp1)
        self.assertIsNotNone(m_script_src, f"Missing script-src in CSP: {csp1}")
        assert m_script_src is not None
        script_src = m_script_src.group(1)
        self.assertNotIn("'unsafe-inline'", script_src)

        m_nonce1 = re.search(r"'nonce-([^']+)'", script_src)
        m_nonce2 = re.search(r"script-src[^;]*'nonce-([^']+)'", csp2)
        self.assertIsNotNone(m_nonce1)
        self.assertIsNotNone(m_nonce2)
        assert m_nonce1 is not None and m_nonce2 is not None
        nonce1 = m_nonce1.group(1)
        nonce2 = m_nonce2.group(1)
        self.assertNotEqual(nonce1, nonce2, "CSP script nonce must rotate per render")

        # Every <script ...> tag must carry the exact matching nonce
        script_tags = re.findall(r"<script\b([^>]*)>", html, flags=re.IGNORECASE)
        self.assertGreaterEqual(len(script_tags), 2)
        for attrs in script_tags:
            self.assertIn(f'nonce="{nonce1}"', attrs, f"Script tag missing CSP nonce: <script{attrs}>")

        # const UI_CSRF = "<active_csrf>" must be present
        active_csrf = local_ui.get_active_ui_csrf()
        self.assertTrue(active_csrf)
        self.assertIn(f'const UI_CSRF = "{active_csrf}"', html)

    def test_node_check_ui_asset_js_and_rendered_script_blocks(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node not found on PATH")

        # 1. Check standalone ui_assets/*.js
        for js_name in ("i18n.js", "app.js"):
            js_path = UI_ASSETS_DIR / js_name
            self.assertTrue(js_path.is_file(), f"Missing {js_path}")
            res = subprocess.run(
                [node, "--check", str(js_path)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            self.assertEqual(res.returncode, 0, f"node --check failed for {js_name}: {res.stderr}")

        # 2. Check every rendered <script nonce="..."> block from GET /ui
        app = _build_minimal_ui_app()
        st, _hdrs, body = asyncio.run(_asgi_get(app, "/ui"))
        self.assertEqual(st, 200)
        html = body.decode("utf-8")
        blocks = re.findall(r"<script\b[^>]*>([\s\S]*?)</script>", html, flags=re.IGNORECASE)
        self.assertGreaterEqual(len(blocks), 2)

        with tempfile.TemporaryDirectory(prefix="gb_ui_js_") as td:
            for idx, code in enumerate(blocks):
                tmp_js = Path(td) / f"block_{idx}.js"
                tmp_js.write_text(code, encoding="utf-8")
                res = subprocess.run(
                    [node, "--check", str(tmp_js)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                self.assertEqual(res.returncode, 0, f"node --check failed on /ui script block #{idx}: {res.stderr}")


if __name__ == "__main__":
    unittest.main()
