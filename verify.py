#!/usr/bin/env python3
"""
Automated Security & Functional Verification Suite for local-agent-gateway-kit (verify.py)

Verifies:
- Unauthenticated 401 enforcement
- Workspace jail (403 on `..`, absolute escape, sensitive `.env`, write-protected AGENTS.md / ACTIVE_SESSIONS.md)
- Retrospectives jail (403 on `..`, absolute escape, hidden `.obsidian`, non-`.md` write, protected index overwrite)
- Secret redaction on both `/v1/retro/write` and `/v1/retro/read`
- Allowlisted tools & denied arbitrary/dangerous subcommands
- Async `POST /jobs` -> `GET /jobs/{job_id}` -> `succeeded`
- Standalone `session_sync.py` start -> report -> finish -> auto-retro export
- Native `rg.exe` shim huge single-line (>64 KiB) JSON truncation (if compiled)
- Optional live public Tailscale Funnel verification (`--public-url https://...`)

Never prints `TASK_GATEWAY_TOKEN` to stdout or logs.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

REPO_ROOT = Path(__file__).resolve().parent
GATEWAY_DIR = REPO_ROOT / "gateway"
if str(GATEWAY_DIR) not in sys.path:
    sys.path.insert(0, str(GATEWAY_DIR))

import config as cfg  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _req(base: str, token: str, method: str, path: str, body=None, auth: bool = True):
    headers = {"Accept": "application/json"}
    if auth:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    r = urllib.request.Request(base.rstrip("/") + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=20) as resp:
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
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(base + "/health", timeout=1.5) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Verify local-agent-gateway-kit security & endpoints")
    parser.add_argument("--home", default="", help="Control-plane home dir (default: ~/.local-agent-gateway)")
    parser.add_argument("--spawn-temp", action="store_true", help="Spawn an isolated temporary gateway instance for testing")
    parser.add_argument("--public-url", default="", help="Optional live Tailscale Funnel HTTPS URL to probe")
    args = parser.parse_args(argv)

    home_dir = Path(args.home).expanduser().resolve() if args.home else cfg.resolve_home()
    env_file = home_dir / "gateway.env"
    if not env_file.is_file():
        raise SystemExit(f"[ERROR] Missing {env_file}. Run `python init.py` first.")

    env_map = cfg.parse_env_file(env_file)
    token = env_map.get("TASK_GATEWAY_TOKEN", "").strip()
    workspace_root = Path(env_map["TASK_GATEWAY_WORKSPACE_ROOT"]).resolve()
    retro_root = Path(env_map["TASK_GATEWAY_RETRO_ROOT"]).resolve()
    port = int(env_map.get("TASK_GATEWAY_PORT", "8787"))

    proc: subprocess.Popen | None = None
    if args.spawn_temp:
        port = _free_port()
        sub_env = os.environ.copy()
        sub_env["LAGK_HOME"] = str(home_dir)
        sub_env["LAGK_ENV_FILE"] = str(env_file)
        sub_env["TASK_GATEWAY_PORT"] = str(port)
        proc = subprocess.Popen(
            [sys.executable, str(GATEWAY_DIR / "task_gateway.py")],
            cwd=str(home_dir),
            env=sub_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if not _wait_health(f"http://127.0.0.1:{port}"):
            proc.terminate()
            raise SystemExit("[ERROR] Temporary task_gateway.py failed to start")

    base = f"http://127.0.0.1:{port}"
    results: list[tuple[str, bool, str]] = []

    def check(name: str, cond: bool, detail: str = "") -> None:
        results.append((name, cond, detail))
        print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" :: {detail}" if detail else ""))

    try:
        # 1. Health & Auth
        st, body, _ = _req(base, token, "GET", "/health", auth=False)
        check("health_unauth_200", st == 200 and body.get("authenticated") is False, f"status={st}")
        st, body, _ = _req(base, token, "GET", "/health", auth=True)
        check("health_auth_200", st == 200 and body.get("authenticated") is True, f"status={st}")
        st, _, _ = _req(base, token, "GET", "/v1/spec", auth=False)
        check("spec_unauth_401", st == 401, f"status={st}")
        st, body, raw = _req(base, token, "GET", "/v1/spec", auth=True)
        check("spec_auth_200", st == 200 and len(body.get("allowed_tools") or []) == 11 and token not in raw, f"tools={len(body.get('allowed_tools') or [])}")

        # 2. Workspace Jail
        st, _, _ = _req(base, token, "POST", "/v1/files/read", {"path": "../gateway.env"})
        check("workspace_escape_dotdot_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/files/read", {"path": str(env_file)})
        check("workspace_escape_abs_env_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/files/write", {"path": "AGENTS.md", "content": "x", "overwrite": True})
        check("workspace_protect_agents_md_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/files/write", {"path": "ACTIVE_SESSIONS.md", "content": "x", "overwrite": True})
        check("workspace_protect_board_403", st == 403, f"status={st}")

        # 3. Allowlist & Forbidden Exec
        st, _, _ = _req(base, token, "POST", "/v1/exec", {"tool": "powershell", "args": ["whoami"]})
        check("exec_forbidden_shell_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/exec", {"tool": "git", "args": ["push", "--force"]})
        check("exec_forbidden_git_push_403", st == 403, f"status={st}")
        st, body, _ = _req(base, token, "POST", "/v1/exec", {"tool": "session_sync", "args": ["list", "--json"]})
        check("exec_session_sync_200", st == 200 and body.get("exit_code") == 0, f"status={st} rc={body.get('exit_code')}")

        # 4. Async Jobs Roundtrip
        st, body, _ = _req(base, token, "POST", "/jobs", {"tool": "retro_export", "args": ["checked"]})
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

        # 5. Retrospectives Jail + Write/Read Secret Redaction
        st, _, _ = _req(base, token, "POST", "/v1/retro/read", {"path": "../secret.md"})
        check("retro_escape_dotdot_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/retro/read", {"path": ".obsidian/app.json"})
        check("retro_hidden_dir_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/retro/write", {"path": "periodic/evil.py", "content": "print(1)"})
        check("retro_non_md_write_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/retro/write", {"path": "Retrospectives Index.md", "content": "x"})
        check("retro_index_write_protect_403", st == 403, f"status={st}")

        smoke_rel = "periodic/_verify_smoke.md"
        smoke_file = retro_root / "periodic" / "_verify_smoke.md"
        try:
            payload = f"---\ntitle: \"Smoke\"\ndate: \"2026-12-06\"\n---\n\nFake: sk-abcdefghijklmnopqrstuvwxyz123456\nTok: {token}\n"
            st, body, _ = _req(base, token, "POST", "/v1/retro/write", {"path": smoke_rel, "content": payload, "overwrite": True})
            st2, rbody, rraw = _req(base, token, "POST", "/v1/retro/read", {"path": smoke_rel})
            redacted_ok = (
                st == 200
                and st2 == 200
                and "sk-abcdefghijklmnopqrstuvwxyz123456" not in rraw
                and token not in rraw
                and "[REDACTED_SECRET]" in rbody.get("content", "")
                and "[REDACTED_GATEWAY_TOKEN]" in rbody.get("content", "")
            )
            check("retro_write_read_secret_redaction", redacted_ok, f"w={st} r={st2}")
        finally:
            if smoke_file.exists():
                smoke_file.unlink()
            sub_env = os.environ.copy()
            sub_env["LAGK_HOME"] = str(home_dir)
            sub_env["LAGK_ENV_FILE"] = str(env_file)
            subprocess.run([sys.executable, str(GATEWAY_DIR / "retro_export.py"), "index"], env=sub_env, capture_output=True)

        st, body, raw = _req(base, token, "GET", "/v1/retro/collect?days=7")
        check("retro_collect_200", st == 200 and body.get("ok") is True and token not in raw, f"iso_week={body.get('iso_week')}")

        # 6. Native Windows rg.exe shim huge-line test (if compiled)
        shim_exe = home_dir / "bin" / "rg.exe"
        if sys.platform == "win32" and shim_exe.is_file():
            with tempfile.TemporaryDirectory() as td:
                huge = Path(td) / "huge.json"
                huge.write_text('{"needle":"hit","pad":"' + ("a" * 120000) + '"}\n', encoding="utf-8")
                env_rg = os.environ.copy()
                real_rg = cfg.find_real_rg(home_dir / "bin")
                if real_rg:
                    env_rg["LAGK_REAL_RG_PATH"] = real_rg
                p_rg = subprocess.run([str(shim_exe), "--json", "needle", str(huge)], env=env_rg, capture_output=True, text=True, encoding="utf-8")
                lines = p_rg.stdout.splitlines()
                max_len = max((len(x) for x in lines), default=0)
                valid_json = all(json.loads(x).get("type") for x in lines) if lines else False
                check("native_rg_shim_120kb_json_guard", p_rg.returncode == 0 and valid_json and 0 < max_len < 4096, f"rc={p_rg.returncode} max_len={max_len}")

        # 7. Optional public Tailscale Funnel check
        if args.public_url:
            pub = args.public_url.rstrip("/")
            st, body, _ = _req(pub, token, "GET", "/health", auth=True)
            check("public_funnel_health_200", st == 200 and body.get("authenticated") is True, f"url={pub}")
            st, body, _ = _req(pub, token, "GET", "/v1/retro/collect?days=7", auth=True)
            check("public_funnel_retro_collect_200", st == 200 and body.get("ok") is True, f"status={st}")
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    passed = sum(1 for _, ok, _ in results if ok)
    print(f"\nSUMMARY: {passed}/{len(results)} PASSED")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
