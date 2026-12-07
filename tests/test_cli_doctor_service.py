"""Unit tests for gateway.cli, gateway.doctor, gateway.service, and Windows PID-reuse guard."""

from __future__ import annotations

import contextlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

import gateway
from gateway import cli, doctor, service, task_gateway_ctl


class TestCliDoctorService(unittest.TestCase):
    def test_cli_version(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            with self.assertRaises(SystemExit) as cm:
                cli.main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn(gateway.__version__, buf.getvalue())

    def test_doctor_json_and_zero_secret_leak(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_doc_unit_") as td:
            root = Path(td)
            home = root / "home"
            ws = root / "ws"
            (home / "state").mkdir(parents=True)
            (home / "logs").mkdir(parents=True)
            ws.mkdir()

            class _OkHandler(BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"ok":true,"authenticated":false}')

                def log_message(self, _fmt, *_args):
                    pass

            srv = HTTPServer(("127.0.0.1", 0), _OkHandler)
            port = int(srv.server_address[1])
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                secret_tok = secrets.token_hex(32)
                env_file = home / "gateway.env"
                env_file.write_text(
                    f"TASK_GATEWAY_TOKEN={secret_tok}\n"
                    f"TASK_GATEWAY_PORT={port}\n"
                    f"TASK_GATEWAY_WORKSPACE_ROOT={ws}\n",
                    encoding="utf-8",
                )

                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = doctor.run_doctor(home_dir=home, live=False, as_json=True)
                raw_json = buf.getvalue()
                report = json.loads(raw_json)
            finally:
                srv.shutdown()
                srv.server_close()

            self.assertIn(rc, (0, 1))
            self.assertIsInstance(report.get("checks"), list)
            self.assertGreaterEqual(len(report["checks"]), 5)
            # Zero secret leak anywhere in JSON report
            self.assertNotIn(secret_tok, raw_json)
            self.assertNotIn(secret_tok[:16], raw_json)

    def test_service_render_status_and_ephemeral_uvx_detection(self) -> None:
        for eph in (
            r"C:\Users\dev\AppData\Local\uv\cache\archive-v0\abc123\Scripts\python.exe",
            "/home/dev/.cache/uv/archive-v0/xyz/bin/python",
            "/Users/dev/Library/Caches/uv/environments-v2/abc/bin/python",
            "/tmp/uvx/gembridge/bin/python",
        ):
            with self.subTest(ephemeral=eph):
                is_eph, reason = service.is_ephemeral_python(eph)
                self.assertTrue(is_eph, f"Expected ephemeral for {eph}")
                self.assertTrue(reason)

        for persistent in (
            r"C:\Users\dev\AppData\Roaming\uv\tools\gembridge\Scripts\python.exe",
            "/home/dev/.local/share/uv/tools/gembridge/bin/python",
            "/usr/bin/python3",
        ):
            with self.subTest(persistent=persistent):
                is_eph, _ = service.is_ephemeral_python(persistent)
                self.assertFalse(is_eph, f"Expected persistent for {persistent}")

        with tempfile.TemporaryDirectory(prefix="gb_svc_unit_") as td:
            home = Path(td) / "home"
            home.mkdir()
            rendered = service.render_service(home_dir=home, task_name="GemBridge-Unit-Test")
            self.assertTrue(rendered.get("ok"))
            self.assertTrue(rendered.get("content") or rendered.get("files"))

            # status must be safe and non-crashing for an uninstalled task name (fast mocked subprocess)
            fake_missing = subprocess.CompletedProcess(args=["mock"], returncode=1, stdout="", stderr="not found")
            with mock.patch.object(service.subprocess, "run", return_value=fake_missing):
                st = service.service_status(task_name="GemBridge-Nonexistent-Unit-99999")
            self.assertIsInstance(st, dict)
            self.assertFalse(st.get("installed"))

            # Real install must refuse ephemeral uvx python with actionable guidance
            with mock.patch.object(
                service.sys,
                "executable",
                r"C:\Users\dev\AppData\Local\uv\cache\archive-v0\abc123\Scripts\python.exe",
            ):
                res = service.install_service(home_dir=home, task_name="GemBridge-Eph-Test", dry_run=False)
                self.assertFalse(res.get("ok"))
                self.assertTrue(res.get("ephemeral_python"))
                self.assertIn("uv tool install", str(res.get("detail", "")))

    def test_cli_port_preservation_and_invalid_inputs(self) -> None:
        # Custom port in gateway.env preserved when explicit_port == 0
        self.assertEqual(cli._resolve_port(0, {"TASK_GATEWAY_PORT": "9123"}), 9123)
        self.assertEqual(cli._resolve_port(0, {}), 8787)
        self.assertEqual(cli._resolve_port(9444, {"TASK_GATEWAY_PORT": "9123"}), 9444)

        # Invalid explicit port rejected
        with self.assertRaises(ValueError):
            cli._resolve_port(80, {})
        with self.assertRaises(ValueError):
            cli._resolve_port(70000, {})

        # CLI home-dir & broad-root workspace rejection
        with tempfile.TemporaryDirectory(prefix="gb_cli_unit_") as td:
            home = Path(td) / "home"
            home.mkdir()
            with self.assertRaises(ValueError):
                cli._validate_cli_workspace(str(home), home, allow_broad=False)
            with self.assertRaises(ValueError):
                cli._validate_cli_workspace(str(Path.home()), home, allow_broad=False)

    def test_windows_pid_reuse_guard(self) -> None:
        # Test _cmdline_matches_script directly (cross-platform)
        self.assertTrue(task_gateway_ctl._cmdline_matches_script('python.exe "C:\\gw\\task_gateway.py"', "task_gateway.py"))
        self.assertTrue(task_gateway_ctl._cmdline_matches_script("python -m gateway.task_gateway", "task_gateway.py"))
        self.assertFalse(task_gateway_ctl._cmdline_matches_script("python.exe unrelated_decoy.py", "task_gateway.py"))

        if os.name == "nt":
            my_pid = os.getpid()
            # Current process is python.exe, so Windows image check passes -> exercises cmdline verification!
            with mock.patch.object(task_gateway_ctl, "_get_windows_cmdline", return_value="python.exe decoy_worker.py"):
                self.assertFalse(task_gateway_ctl._pid_is_task_gateway(my_pid, "task_gateway.py"))

            # Fail closed when cmdline query returns None
            with mock.patch.object(task_gateway_ctl, "_get_windows_cmdline", return_value=None):
                self.assertFalse(task_gateway_ctl._pid_is_task_gateway(my_pid, "task_gateway.py"))

            # Matches when cmdline runs task_gateway.py
            with mock.patch.object(
                task_gateway_ctl,
                "_get_windows_cmdline",
                return_value=f'"{sys.executable}" "C:\\demo\\gateway\\task_gateway.py"',
            ):
                self.assertTrue(task_gateway_ctl._pid_is_task_gateway(my_pid, "task_gateway.py"))


if __name__ == "__main__":
    unittest.main()
