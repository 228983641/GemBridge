#!/usr/bin/env python3
"""
Unified CLI for GemBridge (`gembridge up`, `gembridge init`, `gembridge verify`, `gembridge status`, etc.).

Example:
  gembridge up --workspace /path/to/your/code --tunnel quick
  gembridge up --workspace /path/to/your/code --tunnel funnel
  gembridge up --workspace /path/to/your/code --tunnel none --read-only
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

GATEWAY_DIR = Path(__file__).resolve().parent
REPO_ROOT = GATEWAY_DIR.parent
if str(GATEWAY_DIR) not in sys.path:
    sys.path.insert(0, str(GATEWAY_DIR))

import config as cfg  # noqa: E402
import mcp_server  # noqa: E402

IS_WIN = sys.platform == "win32"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_TRYCF_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com", re.IGNORECASE)


def _kill_tree(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    if IS_WIN:
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
        )
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except OSError:
            try:
                proc.terminate()
            except OSError:
                pass
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass


def _probe_port_state(port: int) -> str:
    """Return 'free', 'gembridge', or 'other' for 127.0.0.1:<port>."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://127.0.0.1:{port}/health", timeout=1.0) as resp:
            if resp.status == 200:
                body = resp.read(512).decode("utf-8", errors="replace")
                if "task-gateway" in body or "gembridge" in body.lower():
                    return "gembridge"
                return "other"
    except Exception:
        pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        if sock.connect_ex(("127.0.0.1", port)) == 0:
            return "other"
    return "free"


def _fetch_local_overview(port: int) -> dict | None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://127.0.0.1:{port}/_local/api/overview", timeout=1.5) as resp:
            if resp.status == 200:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        pass
    return None


def _resolve_tunnel_mode(requested: str) -> str:
    if requested != "auto":
        return requested
    if _is_tailscale_funnel_available():
        return "funnel"
    if shutil.which("cloudflared"):
        return "quick"
    if shutil.which("tailscale"):
        return "funnel"
    return "none"


def _start_tunnel(tunnel_mode: str, port: int) -> tuple[str, subprocess.Popen | None]:
    """Start requested HTTPS tunnel and return (public_url, child_proc_or_None)."""
    if tunnel_mode == "quick":
        cf_bin = shutil.which("cloudflared")
        if not cf_bin:
            print("[WARN] 'cloudflared' not found on PATH; running in local-only mode (--tunnel none).")
            return "", None
        cf_kwargs: dict[str, object] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
        }
        if not IS_WIN:
            cf_kwargs["start_new_session"] = True
        else:
            cf_kwargs["creationflags"] = CREATE_NO_WINDOW
        cf_proc = subprocess.Popen(
            [cf_bin, "tunnel", "--url", f"http://127.0.0.1:{port}", "--protocol", "http2"],
            **cf_kwargs,
        )
        url_found = threading.Event()
        found_holder = {"url": ""}

        def _watch_cf() -> None:
            assert cf_proc is not None and cf_proc.stdout is not None
            for raw_ln in cf_proc.stdout:
                line = raw_ln.decode("utf-8", errors="replace")
                m = _TRYCF_RE.search(line)
                if m and not found_holder["url"]:
                    found_holder["url"] = m.group(0).rstrip("/")
                    url_found.set()

        threading.Thread(target=_watch_cf, daemon=True).start()
        if url_found.wait(timeout=20.0):
            return found_holder["url"], cf_proc
        print("[WARN] Timed out waiting for trycloudflare.com URL (tunnel may still be connecting).")
        return "", cf_proc

    if tunnel_mode == "funnel":
        ts_bin = shutil.which("tailscale")
        if not ts_bin:
            print("[WARN] 'tailscale' not found on PATH; running in local-only mode.")
            return "", None
        res = subprocess.run(
            [ts_bin, "funnel", "--bg", str(port)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=CREATE_NO_WINDOW,
        )
        combined = f"{res.stdout or ''}\n{res.stderr or ''}".strip()
        auth_url_m = re.search(r"https://login\.tailscale\.com/\S+", combined)
        if auth_url_m:
            print("[ACTION REQUIRED] Enable Tailscale Funnel once in your browser:")
            print(f"  {auth_url_m.group(0)}")
            print("Then re-run 'gembridge up' (or run with '--tunnel quick' using cloudflared).")
            return "", None
        if res.returncode != 0:
            first_err = next((ln.strip() for ln in combined.splitlines() if ln.strip()), f"exit {res.returncode}")
            print(f"[WARN] tailscale funnel failed ({first_err}); running in local-only mode.")
            return "", None
        return _detect_tailscale_url(), None

    return "", None


def _print_no_tunnel_hint() -> None:
    print("[TIP] No HTTPS tunnel detected (cloud AI clients like Gemini/Claude Web require HTTPS).")
    if IS_WIN:
        print("      Quick trial (no account): winget install Cloudflare.cloudflared")
    elif sys.platform == "darwin":
        print("      Quick trial (no account): brew install cloudflared")
    else:
        print("      Quick trial (no account): https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/")
    print("      Permanent HTTPS URL     : https://tailscale.com/download (then run: tailscale funnel --bg 8787)")


def _wait_health(port: int, timeout_s: float = 15.0) -> bool:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout_s
    url = f"http://127.0.0.1:{port}/health"
    while time.monotonic() < deadline:
        try:
            with opener.open(url, timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def _detect_tailscale_url() -> str:
    ts = shutil.which("tailscale")
    if not ts:
        return ""
    try:
        proc = subprocess.run(
            [ts, "status", "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode == 0:
            data = json.loads(proc.stdout)
            if str(data.get("BackendState") or "") not in ("", "Running"):
                return ""
            dns = ((data.get("Self") or {}).get("DNSName") or "").strip().rstrip(".")
            if dns and dns.endswith(".ts.net"):
                return f"https://{dns}"
    except Exception:
        pass
    return ""


def _is_tailscale_funnel_available() -> bool:
    """Return True if Tailscale is running with a .ts.net DNS name and Funnel is available/configured."""
    ts = shutil.which("tailscale")
    if not ts or not _detect_tailscale_url():
        return False
    try:
        proc = subprocess.run(
            [ts, "funnel", "status"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )
        combined = f"{proc.stdout}\n{proc.stderr}".lower()
        if proc.returncode == 0 and "not enabled" not in combined and "funnel is not" not in combined:
            return True
    except Exception:
        pass
    return False


def _copy_clipboard(secret: str) -> bool:
    try:
        if IS_WIN:
            subprocess.run(["clip"], input=secret.encode("ascii"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=5, creationflags=CREATE_NO_WINDOW)
            return True
        if sys.platform == "darwin" and shutil.which("pbcopy"):
            subprocess.run(["pbcopy"], input=secret.encode("utf-8"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=5)
            return True
        for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]):
            if shutil.which(cmd[0]):
                subprocess.run(cmd, input=secret.encode("utf-8"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=5)
                return True
    except Exception:
        return False
    return False


def _upsert_env(env_file: Path, updates: dict[str, str]) -> None:
    env_file.parent.mkdir(parents=True, exist_ok=True)
    lines = env_file.read_text(encoding="utf-8-sig", errors="replace").splitlines() if env_file.is_file() else ["# Managed by GemBridge CLI - KEEP PRIVATE"]
    seen: set[str] = set()
    out: list[str] = []
    for ln in lines:
        s = ln.strip()
        bare = s[7:].strip() if s.startswith("export ") else s
        if "=" in bare and not bare.startswith("#"):
            k = bare.split("=", 1)[0].strip()
            if k in updates:
                if k not in seen:
                    out.append(f"{k}={updates[k]}")
                    seen.add(k)
                continue
        out.append(ln)
    for k, v in updates.items():
        if k not in seen:
            out.append(f"{k}={v}")
    tmp = env_file.with_name(f".{env_file.name}.{secrets.token_hex(5)}.tmp")
    tmp.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    cfg.tighten_file_acl(tmp, is_dir=False)
    os.replace(tmp, env_file)


def _resolve_requested_profile(args: argparse.Namespace) -> str | None:
    if getattr(args, "read_only", False):
        return "readonly"
    if getattr(args, "standard", False):
        return "standard"
    if getattr(args, "allow_shell", False):
        return "power"
    return None


def _run_up(args: argparse.Namespace) -> int:
    home_dir = Path(args.home).expanduser().resolve() if args.home else cfg.resolve_home()
    env_file = home_dir / "gateway.env"
    req_profile = _resolve_requested_profile(args)

    enter_setup = bool(getattr(args, "setup", False)) or (not env_file.is_file() and not args.workspace)

    if enter_setup:
        home_dir.mkdir(parents=True, exist_ok=True)
        for sub in ("state", "logs"):
            (home_dir / sub).mkdir(parents=True, exist_ok=True)
        cfg.tighten_file_acl(home_dir, is_dir=True)
        env_map = cfg.parse_env_file(env_file) if env_file.is_file() else {}
        port = int(args.port or env_map.get("TASK_GATEWAY_PORT", "8787"))

        port_state = _probe_port_state(port)
        if port_state == "gembridge":
            print(f"[INFO] GemBridge is already running on http://127.0.0.1:{port}/ui")
            print("       Run 'gembridge ui' to open it, 'gembridge status' to inspect, 'gembridge stop' to stop, or pass '--port <other>'.")
            if getattr(args, "open_browser", False):
                webbrowser.open(f"http://127.0.0.1:{port}/ui")
            return 2
        if port_state == "other":
            sys.stderr.write(f"[ERROR] Port {port} on 127.0.0.1 is already in use by another process. Try --port {port + 1}.\n")
            return 2

        sub_env = os.environ.copy()
        if not env_file.is_file():
            for stale_k in (
                "TASK_GATEWAY_TOKEN",
                "TASK_GATEWAY_WORKSPACE_ROOT",
                "TASK_GATEWAY_EXTRA_ROOTS",
                "TASK_GATEWAY_PUBLIC_URL",
            ):
                sub_env.pop(stale_k, None)
        sub_env["LAGK_HOME"] = str(home_dir)
        sub_env["LAGK_ENV_FILE"] = str(env_file)
        sub_env["TASK_GATEWAY_PORT"] = str(port)
        sub_env["TASK_GATEWAY_ALLOW_SETUP_UI"] = "1"
        if getattr(args, "setup", False):
            sub_env["TASK_GATEWAY_SETUP_REQUIRED"] = "1"
        eff_prof = req_profile or "power"
        sub_env["TASK_GATEWAY_SECURITY_PROFILE"] = eff_prof
        sub_env["TASK_GATEWAY_ALLOW_SHELL"] = "1" if eff_prof == "power" else "0"
        sub_env["TASK_GATEWAY_READ_ONLY"] = "1" if eff_prof == "readonly" else "0"

        gw_kwargs: dict[str, object] = {
            "cwd": str(home_dir),
            "env": sub_env,
            "stdin": subprocess.DEVNULL,
        }
        if not IS_WIN:
            gw_kwargs["start_new_session"] = True
        else:
            gw_kwargs["creationflags"] = CREATE_NO_WINDOW

        gw_proc: subprocess.Popen | None = None
        cf_proc: subprocess.Popen | None = None
        stop_evt = threading.Event()

        def _on_setup_signal(_signum: int, _frame: object) -> None:
            stop_evt.set()

        signal.signal(signal.SIGINT, _on_setup_signal)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _on_setup_signal)

        try:
            gw_proc = subprocess.Popen([sys.executable, str(GATEWAY_DIR / "task_gateway.py")], **gw_kwargs)
            if not _wait_health(port, timeout_s=15.0):
                sys.stderr.write(f"[ERROR] GemBridge setup server failed to become healthy on http://127.0.0.1:{port}/health\n")
                return 1
            print("=" * 64)
            print(f"  GemBridge v{mcp_server.MCP_SERVER_VERSION} - First-Run Setup Wizard")
            print("-" * 64)
            print(f"  Local Console  : http://127.0.0.1:{port}/ui")
            print("  Mode           : SETUP REQUIRED (loopback-only; tunnel starts after setup)")
            print("  Next Step      : Open /ui to choose your workspace & security profile.")
            print("=" * 64)
            if args.exit_after_ready:
                return 0
            if getattr(args, "open_browser", False):
                webbrowser.open(f"http://127.0.0.1:{port}/ui")
            print("Waiting for setup completion in /ui... (Press Ctrl+C to stop)")

            tunnel_started = False
            last_poll = 0.0
            while not stop_evt.is_set():
                if gw_proc.poll() is not None:
                    sys.stderr.write(f"[ERROR] task_gateway.py exited unexpectedly (rc={gw_proc.returncode}).\n")
                    return 1
                now_m = time.monotonic()
                if not tunnel_started and (now_m - last_poll) >= 1.0:
                    last_poll = now_m
                    ov = _fetch_local_overview(port)
                    if ov and ov.get("ok") and not ov.get("setup_required"):
                        tunnel_started = True
                        t_mode = _resolve_tunnel_mode(args.tunnel)
                        pub_url, cf_proc = _start_tunnel(t_mode, port)
                        if pub_url and env_file.is_file():
                            _upsert_env(env_file, {"TASK_GATEWAY_PUBLIC_URL": pub_url})
                        mcp_ep = f"{pub_url}/mcp" if pub_url else str(ov.get("mcp_url") or f"http://127.0.0.1:{port}/mcp")
                        print("")
                        print("=" * 64)
                        print(f"  GemBridge v{mcp_server.MCP_SERVER_VERSION} is LIVE")
                        print("-" * 64)
                        print(f"  MCP Endpoint   : {mcp_ep}")
                        print(f"  Local Console  : http://127.0.0.1:{port}/ui")
                        print(f"  Workspace      : {ov.get('workspace_root', '-')}")
                        print(f"  Mode           : {str(ov.get('security_profile', 'power')).upper()} ({ov.get('mcp_tools_count', 20)} MCP tools)")
                        print(f"  Token          : hidden in {env_file} (copy via /ui or 'gembridge token')")
                        print("=" * 64)
                        if args.tunnel == "auto" and t_mode == "none" and not pub_url:
                            _print_no_tunnel_hint()
                        print("Press Ctrl+C to stop GemBridge cleanly.")
                time.sleep(0.3)
            return 0
        finally:
            _kill_tree(cf_proc)
            _kill_tree(gw_proc)

    if not env_file.is_file():
        init_py = REPO_ROOT / "init.py"
        if init_py.is_file() and (REPO_ROOT / "templates").is_dir():
            init_cmd = [
                sys.executable,
                str(init_py),
                "--non-interactive",
                "--home",
                str(home_dir),
                "--workspace",
                str(Path(args.workspace).expanduser().resolve()),
                "--port",
                str(args.port),
            ]
            if args.allow_self_workspace:
                init_cmd.append("--allow-self-workspace")
            res = subprocess.run(init_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
            if res.returncode != 0:
                sys.stderr.write(res.stderr or res.stdout)
                return res.returncode
        else:
            ws = Path(args.workspace).expanduser().resolve()
            if not ws.is_dir():
                sys.stderr.write(f"[ERROR] Workspace directory does not exist: {ws}\n")
                return 2
            home_dir.mkdir(parents=True, exist_ok=True)
            cfg.tighten_file_acl(home_dir, is_dir=True)
            init_prof = req_profile or "power"
            _upsert_env(
                env_file,
                {
                    "TASK_GATEWAY_TOKEN": secrets.token_hex(32),
                    "TASK_GATEWAY_PORT": str(args.port),
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": init_prof,
                    "TASK_GATEWAY_ALLOW_SHELL": "1" if init_prof == "power" else "0",
                    "TASK_GATEWAY_READ_ONLY": "1" if init_prof == "readonly" else "0",
                    "LAGK_HOME": str(home_dir),
                },
            )

    env_map = cfg.parse_env_file(env_file)
    updates: dict[str, str] = {}
    if args.workspace:
        ws_path = Path(args.workspace).expanduser().resolve()
        if not ws_path.is_dir():
            sys.stderr.write(f"[ERROR] Workspace directory does not exist: {ws_path}\n")
            return 2
        updates["TASK_GATEWAY_WORKSPACE_ROOT"] = str(ws_path)
    if args.port:
        updates["TASK_GATEWAY_PORT"] = str(args.port)
    if req_profile is not None:
        updates["TASK_GATEWAY_SECURITY_PROFILE"] = req_profile
        updates["TASK_GATEWAY_ALLOW_SHELL"] = "1" if req_profile == "power" else "0"
        updates["TASK_GATEWAY_READ_ONLY"] = "1" if req_profile == "readonly" else "0"
    elif "TASK_GATEWAY_SECURITY_PROFILE" not in env_map and "TASK_GATEWAY_READ_ONLY" not in env_map and "TASK_GATEWAY_ALLOW_SHELL" not in env_map:
        updates["TASK_GATEWAY_SECURITY_PROFILE"] = "power"
        updates["TASK_GATEWAY_ALLOW_SHELL"] = "1"
        updates["TASK_GATEWAY_READ_ONLY"] = "0"
    if args.extra_roots:
        updates["TASK_GATEWAY_EXTRA_ROOTS"] = args.extra_roots
    if updates:
        _upsert_env(env_file, updates)
        env_map = cfg.parse_env_file(env_file)

    port = int(env_map.get("TASK_GATEWAY_PORT", str(args.port or 8787)))
    ws_str = env_map.get("TASK_GATEWAY_WORKSPACE_ROOT", "")
    token = env_map.get("TASK_GATEWAY_TOKEN", "").strip()
    ok_tok, tok_err = cfg.validate_gateway_token(token)
    if not ok_tok:
        sys.stderr.write(f"[ERROR] {tok_err}\n")
        return 2

    if args.copy_token:
        copied = _copy_clipboard(token)
        print("[CLIPBOARD] TASK_GATEWAY_TOKEN copied to clipboard." if copied else "[WARN] Clipboard utility not available.")

    port_state = _probe_port_state(port)
    if port_state == "gembridge":
        print(f"[INFO] GemBridge is already running on http://127.0.0.1:{port}/ui")
        print("       Run 'gembridge ui' to open it, 'gembridge status' to inspect, 'gembridge stop' to stop, or pass '--port <other>'.")
        if getattr(args, "open_browser", False):
            webbrowser.open(f"http://127.0.0.1:{port}/ui")
        return 2
    if port_state == "other":
        sys.stderr.write(f"[ERROR] Port {port} on 127.0.0.1 is already in use by another process. Try --port {port + 1}.\n")
        return 2

    # Resolve tunnel mode: prefer stable Tailscale Funnel over ephemeral cloudflared when Funnel is available
    tunnel_mode = _resolve_tunnel_mode(args.tunnel)

    sub_env = os.environ.copy()
    sub_env["LAGK_HOME"] = str(home_dir)
    sub_env["LAGK_ENV_FILE"] = str(env_file)
    sub_env["TASK_GATEWAY_PORT"] = str(port)
    if req_profile is not None:
        sub_env["TASK_GATEWAY_SECURITY_PROFILE"] = req_profile
        sub_env["TASK_GATEWAY_ALLOW_SHELL"] = "1" if req_profile == "power" else "0"
        sub_env["TASK_GATEWAY_READ_ONLY"] = "1" if req_profile == "readonly" else "0"
    if args.extra_roots:
        sub_env["TASK_GATEWAY_EXTRA_ROOTS"] = args.extra_roots

    gw_kwargs: dict[str, object] = {
        "cwd": str(home_dir),
        "env": sub_env,
        "stdin": subprocess.DEVNULL,
    }
    if not IS_WIN:
        gw_kwargs["start_new_session"] = True
    else:
        gw_kwargs["creationflags"] = CREATE_NO_WINDOW

    gw_proc: subprocess.Popen | None = None
    cf_proc: subprocess.Popen | None = None
    stop_evt = threading.Event()

    def _on_signal(_signum: int, _frame: object) -> None:
        stop_evt.set()

    signal.signal(signal.SIGINT, _on_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_signal)

    try:
        gw_proc = subprocess.Popen([sys.executable, str(GATEWAY_DIR / "task_gateway.py")], **gw_kwargs)
        if not _wait_health(port, timeout_s=15.0):
            sys.stderr.write(f"[ERROR] GemBridge failed to become healthy on http://127.0.0.1:{port}/health\n")
            return 1

        public_url, cf_proc = _start_tunnel(tunnel_mode, port)
        if public_url:
            _upsert_env(env_file, {"TASK_GATEWAY_PUBLIC_URL": public_url})

        prev_env_file = os.environ.get("LAGK_ENV_FILE")
        prev_home = os.environ.get("LAGK_HOME")
        try:
            os.environ["LAGK_HOME"] = str(home_dir)
            os.environ["LAGK_ENV_FILE"] = str(env_file)
            if req_profile is not None:
                eff_profile = req_profile
                read_only_eff = eff_profile == "readonly"
                allow_shell_eff = eff_profile == "power"
            else:
                eff_profile, allow_shell_eff, read_only_eff = cfg.get_security_profile(home_dir)
        finally:
            if prev_env_file is None:
                os.environ.pop("LAGK_ENV_FILE", None)
            else:
                os.environ["LAGK_ENV_FILE"] = prev_env_file
            if prev_home is None:
                os.environ.pop("LAGK_HOME", None)
            else:
                os.environ["LAGK_HOME"] = prev_home

        tools_cnt = len(mcp_server.list_effective_tool_names(allow_shell=allow_shell_eff, read_only=read_only_eff))
        mode_label = (
            f"READ-ONLY AUDIT ({tools_cnt} MCP tools)"
            if read_only_eff
            else (f"POWER MODE ({tools_cnt} MCP tools)" if allow_shell_eff else f"STANDARD SAFE ({tools_cnt} MCP tools)")
        )

        mcp_endpoint = f"{public_url}/mcp" if public_url else f"http://127.0.0.1:{port}/mcp"
        print("=" * 64)
        print(f"  GemBridge v{mcp_server.MCP_SERVER_VERSION} is LIVE")
        print("-" * 64)
        print(f"  MCP Endpoint   : {mcp_endpoint}")
        print(f"  Local Console  : http://127.0.0.1:{port}/ui")
        print(f"  Workspace      : {ws_str}")
        if env_map.get("TASK_GATEWAY_EXTRA_ROOTS"):
            print(f"  Extra Mounts   : {env_map['TASK_GATEWAY_EXTRA_ROOTS']}")
        print(f"  Mode           : {mode_label}")
        print(f"  Token          : hidden in {env_file} (copy via /ui, --copy-token, or 'gembridge token')")
        print("=" * 64)
        if args.tunnel == "auto" and tunnel_mode == "none" and not public_url:
            _print_no_tunnel_hint()
        if args.exit_after_ready:
            return 0
        if getattr(args, "open_browser", False):
            webbrowser.open(f"http://127.0.0.1:{port}/ui")
        print("Press Ctrl+C to stop GemBridge cleanly.")

        while not stop_evt.is_set():
            if gw_proc.poll() is not None:
                sys.stderr.write(f"[ERROR] task_gateway.py exited unexpectedly (rc={gw_proc.returncode}).\n")
                return 1
            time.sleep(0.3)
        return 0
    finally:
        _kill_tree(cf_proc)
        _kill_tree(gw_proc)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="gembridge", description="GemBridge unified CLI")
    sub = parser.add_subparsers(dest="cmd")

    p_up = sub.add_parser("up", help="Start GemBridge (+ optional HTTPS tunnel) in one terminal")
    p_up.add_argument("--workspace", default="", help="Code workspace folder to expose (omit on first run to open /ui Setup Wizard)")
    p_up.add_argument("--home", default="", help="Control-plane home dir (default: ~/.local-agent-gateway)")
    p_up.add_argument("--port", type=int, default=8787, help="Local loopback port (default: 8787)")
    p_up.add_argument("--tunnel", choices=("auto", "quick", "funnel", "none"), default="auto", help="HTTPS tunnel mode (auto prefers Tailscale Funnel > cloudflared)")
    p_up.add_argument("--setup", action="store_true", help="Open loopback-only First-Run Setup Wizard at /ui (disables public tunnels)")
    p_up.add_argument("--allow-shell", action="store_true", help="Explicitly run in Power mode (default in v0.6.0)")
    p_up.add_argument("--standard", "--strict", dest="standard", action="store_true", help="Run in Standard mode (18 tools, allowlisted runners only, no arbitrary shell)")
    p_up.add_argument("--read-only", action="store_true", help="Run in strict Read-Only audit mode (12 tools, zero writes, zero shell)")
    p_up.add_argument("--extra-roots", default="", help="Extra named mounts, e.g. 'docs:ro=/path/to/docs;libs=/path/to/libs'")
    p_up.add_argument("--copy-token", action="store_true", help="Copy TASK_GATEWAY_TOKEN to clipboard")
    p_up.add_argument("--open", dest="open_browser", action="store_true", help="Open Local Control Center (/ui) in default browser once ready")
    p_up.add_argument("--allow-self-workspace", "--allow-broad-workspace", dest="allow_self_workspace", action="store_true", help=argparse.SUPPRESS)
    p_up.add_argument("--exit-after-ready", action="store_true", help=argparse.SUPPRESS)

    p_ui = sub.add_parser("ui", help="Open the Local Control Center (/ui) in your default browser")
    p_ui.add_argument("--home", default="", help="Control-plane home dir (default: ~/.local-agent-gateway)")
    p_ui.add_argument("--port", type=int, default=0, help="Override local port (default: from gateway.env or 8787)")

    p_tok = sub.add_parser("token", help="Copy TASK_GATEWAY_TOKEN to clipboard without printing it")
    p_tok.add_argument("--home", default="", help="Control-plane home dir (default: ~/.local-agent-gateway)")

    for passthrough in ("init", "verify", "status", "stop", "restart", "rotate-token"):
        p_pt = sub.add_parser(passthrough, help=f"Delegate to GemBridge {passthrough}", add_help=False)
        p_pt.add_argument("rest", nargs=argparse.REMAINDER)

    args = parser.parse_args(argv)
    if args.cmd == "up":
        sys.exit(_run_up(args))
    if args.cmd == "ui":
        home_dir = Path(args.home).expanduser().resolve() if args.home else cfg.resolve_home()
        env_map = cfg.parse_env_file(home_dir / "gateway.env") if (home_dir / "gateway.env").is_file() else {}
        port = int(args.port or env_map.get("TASK_GATEWAY_PORT", "8787"))
        url = f"http://127.0.0.1:{port}/ui"
        if _probe_port_state(port) != "gembridge":
            print(f"[WARN] GemBridge does not appear to be running on port {port}. Start it with: gembridge up")
        print(f"Opening {url}")
        webbrowser.open(url)
        sys.exit(0)
    if args.cmd == "token":
        home_dir = Path(args.home).expanduser().resolve() if args.home else cfg.resolve_home()
        env_file = home_dir / "gateway.env"
        if not env_file.is_file():
            sys.exit(f"[ERROR] Missing {env_file}. Run 'gembridge up' first.")
        tok = cfg.parse_env_file(env_file).get("TASK_GATEWAY_TOKEN", "").strip()
        ok_tok, tok_err = cfg.validate_gateway_token(tok)
        if not ok_tok:
            sys.exit(f"[ERROR] {tok_err}")
        if _copy_clipboard(tok):
            print("[CLIPBOARD] TASK_GATEWAY_TOKEN copied to clipboard (secret hidden).")
            sys.exit(0)
        sys.exit(f"[ERROR] Clipboard utility not available. Open http://127.0.0.1:8787/ui or read {env_file} privately.")
    if args.cmd == "init":
        script = REPO_ROOT / "init.py"
        if not script.is_file():
            sys.exit("[ERROR] init.py is only available from a GemBridge source checkout; use `gembridge up --workspace <path>`.")
        sys.exit(subprocess.call([sys.executable, str(script), *args.rest]))
    if args.cmd == "verify":
        script = REPO_ROOT / "verify.py"
        if not script.is_file():
            sys.exit("[ERROR] verify.py is only available from a GemBridge source checkout.")
        sys.exit(subprocess.call([sys.executable, str(script), *args.rest]))
    if args.cmd in ("status", "stop", "restart", "rotate-token"):
        ctl = GATEWAY_DIR / "task_gateway_ctl.py"
        sys.exit(subprocess.call([sys.executable, str(ctl), args.cmd, *args.rest]))

    parser.print_help()
    sys.exit(0)


if __name__ == "__main__":
    main()
