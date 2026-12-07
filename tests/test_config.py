"""Unit tests for gateway.config helpers (pure stdlib)."""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath
import tempfile
import unittest
from unittest import mock

from gateway import config as cfg


class TestConfig(unittest.TestCase):
    def test_get_security_profile_process_env_overrides_env_file(self) -> None:
        env_file_map = {
            "TASK_GATEWAY_SECURITY_PROFILE": "readonly",
            "TASK_GATEWAY_READ_ONLY": "1",
            "TASK_GATEWAY_ALLOW_SHELL": "0",
        }
        cleared = {
            "TASK_GATEWAY_SECURITY_PROFILE": "",
            "TASK_GATEWAY_READ_ONLY": "",
            "TASK_GATEWAY_ALLOW_SHELL": "",
        }

        with mock.patch.dict(os.environ, cleared, clear=False):
            # Baseline from env_file_map -> readonly
            self.assertEqual(cfg.get_security_profile(env_map=env_file_map), ("readonly", False, True))

            # Process env profile=power must override file READ_ONLY=1 & ALLOW_SHELL=0
            with mock.patch.dict(os.environ, {"TASK_GATEWAY_SECURITY_PROFILE": "power"}, clear=False):
                self.assertEqual(cfg.get_security_profile(env_map=env_file_map), ("power", True, False))

            # Process env profile=standard overrides file readonly
            with mock.patch.dict(os.environ, {"TASK_GATEWAY_SECURITY_PROFILE": "standard"}, clear=False):
                self.assertEqual(cfg.get_security_profile(env_map=env_file_map), ("standard", False, False))

            # Process env READ_ONLY=0 neutralizes file READ_ONLY=1 and falls through to ALLOW_SHELL=0 (standard)
            with mock.patch.dict(os.environ, {"TASK_GATEWAY_READ_ONLY": "0"}, clear=False):
                self.assertEqual(
                    cfg.get_security_profile(env_map={"TASK_GATEWAY_READ_ONLY": "1", "TASK_GATEWAY_ALLOW_SHELL": "0"}),
                    ("standard", False, False),
                )

            # Empty env + empty file defaults to power
            self.assertEqual(cfg.get_security_profile(env_map={}), ("power", True, False))

    def test_validate_port(self) -> None:
        self.assertEqual(cfg.validate_port(1024), 1024)
        self.assertEqual(cfg.validate_port(8787), 8787)
        self.assertEqual(cfg.validate_port(65535), 65535)
        self.assertEqual(cfg.validate_port("9000"), 9000)  # type: ignore[arg-type]

        for bad in (0, -1, 80, 1023, 65536, 99999, True, False, "abc", None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    cfg.validate_port(bad)  # type: ignore[arg-type]

    def test_validate_workspace_path(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_cfg_ws_") as td:
            root = Path(td)
            ws = root / "project"
            home = root / "ctrl_home"
            ws.mkdir()
            home.mkdir()
            regular_file = root / "file.txt"
            regular_file.write_text("hi", encoding="utf-8")

            # Valid project directory
            self.assertEqual(
                cfg.validate_workspace_path(ws, forbidden_dirs=(home,), must_exist=True),
                ws.resolve(),
            )

            # Control-plane overlap blocked even when allow_broad_roots=True
            with self.assertRaises(ValueError):
                cfg.validate_workspace_path(home, forbidden_dirs=(home,), allow_broad_roots=False)
            with self.assertRaises(ValueError):
                cfg.validate_workspace_path(home, forbidden_dirs=(home,), allow_broad_roots=True)

            # Parent containing control-plane blocked when allow_broad_roots=False
            with self.assertRaises(ValueError):
                cfg.validate_workspace_path(root, forbidden_dirs=(home,), allow_broad_roots=False)

            # User home directory rejected by default, allowed with allow_broad_roots=True
            user_home = Path.home().resolve()
            with self.assertRaises(ValueError):
                cfg.validate_workspace_path(user_home, allow_broad_roots=False)
            self.assertEqual(
                cfg.validate_workspace_path(user_home, allow_broad_roots=True),
                user_home,
            )

            # Rejects file, missing dir (when must_exist=True), empty, control chars
            with self.assertRaises(ValueError):
                cfg.validate_workspace_path(regular_file, must_exist=True)
            with self.assertRaises(ValueError):
                cfg.validate_workspace_path(root / "does_not_exist", must_exist=True)
            for bad in ("", "   ", "foo\x00bar", "foo\nbar", "foo\rbar"):
                with self.assertRaises(ValueError):
                    cfg.validate_workspace_path(bad)

    def test_upsert_env_values_atomic_delete_and_validation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_cfg_env_") as td:
            env_file = Path(td) / "gateway.env"
            env_file.write_text(
                "# keep comment\n"
                "TASK_GATEWAY_PORT=8787\n"
                "TASK_GATEWAY_PUBLIC_URL=https://old.example\n"
                "UNRELATED_KEY=keep_me\n",
                encoding="utf-8",
            )

            # Update one key, add one key, delete one key via None
            cfg.upsert_env_values(
                env_file,
                {
                    "TASK_GATEWAY_PORT": "9876",
                    "TASK_GATEWAY_PUBLIC_URL": None,
                    "TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF": "1",
                },
            )
            raw = env_file.read_text(encoding="utf-8")
            self.assertIn("# keep comment", raw)
            parsed = cfg.parse_env_file(env_file)
            self.assertEqual(parsed.get("TASK_GATEWAY_PORT"), "9876")
            self.assertEqual(parsed.get("UNRELATED_KEY"), "keep_me")
            self.assertEqual(parsed.get("TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF"), "1")
            self.assertNotIn("TASK_GATEWAY_PUBLIC_URL", parsed)

            # No leftover temp sibling files
            siblings = [p.name for p in env_file.parent.iterdir()]
            self.assertEqual(siblings, ["gateway.env"])

            # Control character / '=' rejections must not mutate file
            for bad_updates in (
                {"GOOD_KEY": "bad\nval"},
                {"GOOD_KEY": "bad\rval"},
                {"GOOD_KEY": "bad\x00val"},
                {"BAD\nKEY": "ok"},
                {"BAD\rKEY": "ok"},
                {"BAD\x00KEY": "ok"},
                {"BAD=KEY": "ok"},
                {"   ": "ok"},
            ):
                with self.subTest(bad_updates=bad_updates):
                    with self.assertRaises(ValueError):
                        cfg.upsert_env_values(env_file, bad_updates)
            self.assertEqual(cfg.parse_env_file(env_file), parsed)

    def test_is_os_protected_system_path(self) -> None:
        # POSIX branch (including macOS /private rules)
        with mock.patch.object(cfg.os, "name", "posix"):
            for blocked in (
                PurePosixPath("/etc"),
                PurePosixPath("/etc/passwd"),
                PurePosixPath("/usr/bin"),
                PurePosixPath("/private"),
                PurePosixPath("/private/etc"),
                PurePosixPath("/private/var/db"),
                PurePosixPath("/Library/Preferences"),
            ):
                with self.subTest(posix_blocked=str(blocked)):
                    self.assertTrue(cfg.is_os_protected_system_path(blocked))  # type: ignore[arg-type]

            for allowed in (
                PurePosixPath("/private/tmp"),
                PurePosixPath("/private/tmp/my-ws"),
                PurePosixPath("/private/var/folders/ab/cd/T/ws"),
                PurePosixPath("/home/dev/project"),
                PurePosixPath("/Users/dev/project"),
                PurePosixPath("/tmp/work"),
            ):
                with self.subTest(posix_allowed=str(allowed)):
                    self.assertFalse(cfg.is_os_protected_system_path(allowed))  # type: ignore[arg-type]

        # Windows branch
        class _FakeWinPath:
            def __init__(self, parts: tuple[str, ...]) -> None:
                self.parts = parts

        with mock.patch.object(cfg.os, "name", "nt"):
            self.assertTrue(cfg.is_os_protected_system_path(_FakeWinPath(("C:\\", "Windows", "System32"))))  # type: ignore[arg-type]
            self.assertTrue(cfg.is_os_protected_system_path(_FakeWinPath(("C:\\", "Program Files", "App"))))  # type: ignore[arg-type]
            self.assertFalse(cfg.is_os_protected_system_path(_FakeWinPath(("C:\\", "Users", "dev", "proj"))))  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
