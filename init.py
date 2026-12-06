#!/usr/bin/env python3
"""
One-Command Setup Wizard for local-agent-gateway-kit (init.py)

Generates an isolated control plane outside your workspace, a 64-hex Bearer token
with tight file permissions, optional native Windows `rg.exe` 64 KiB guard shim,
SQLite session store, systemd/launchd service templates, and a copy-pasteable
`local-architect` Gemini Skill.

Usage:
  python init.py
  python init.py --non-interactive --home ~/.local-agent-gateway --workspace /path/to/code --funnel-url https://my-pc.tailxxxxx.ts.net
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import locale
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
from xml.sax.saxutils import escape as xml_escape

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

REPO_ROOT = Path(__file__).resolve().parent
GATEWAY_DIR = REPO_ROOT / "gateway"
TEMPLATES_DIR = REPO_ROOT / "templates"
NATIVE_DIR = REPO_ROOT / "native"
IS_WIN = sys.platform == "win32"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

if str(GATEWAY_DIR) not in sys.path:
    sys.path.insert(0, str(GATEWAY_DIR))

import config as cfg  # noqa: E402

TASK_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
PLACEHOLDER_TOKENS = (
    "REPLACE_WITH",
    "CHANGEME",
    "CHANGE_ME",
    "EXAMPLE",
    "YOUR_TOKEN",
    "YOUR-TOKEN",
    "PLACEHOLDER",
    "DUMMY",
    "TEST_TOKEN",
)


def _is_strong_token(tok: str) -> bool:
    t = (tok or "").strip()
    if len(t) < 32:
        return False
    if any(ch in t for ch in ("\r", "\n", "\x00", " ", "\t")):
        return False
    up = t.upper()
    if any(p in up for p in PLACEHOLDER_TOKENS):
        return False
    if len(set(t)) < 12:
        return False
    return True


def _reject_control_chars(label: str, val: str) -> str:
    if any(ch in val for ch in ("\r", "\n", "\x00")):
        raise SystemExit(f"[ERROR] Invalid {label}: control characters / newlines are not allowed.")
    return val


def _validate_port(raw_port: int | str) -> int:
    try:
        port = int(str(raw_port).strip())
    except ValueError as exc:
        raise SystemExit(f"[ERROR] Invalid port {raw_port!r}: must be an integer between 1024 and 65535.") from exc
    if not (1024 <= port <= 65535):
        raise SystemExit(f"[ERROR] Port {port} out of allowed range (1024..65535).")
    return port


def _get_windows_user_principal() -> str:
    try:
        proc = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            encoding=locale.getpreferredencoding(False),
            errors="replace",
            timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            rows = list(csv.reader(io.StringIO(proc.stdout.strip())))
            if rows and len(rows[0]) >= 2:
                sid = rows[0][1].strip()
                if sid.startswith("S-1-"):
                    return f"*{sid}"
    except Exception:
        pass
    domain = os.environ.get("USERDOMAIN", "").strip()
    user = os.environ.get("USERNAME", "").strip()
    if domain and user:
        return f"{domain}\\{user}"
    return user


def _tighten_acl(path: Path, *, is_dir: bool = False) -> tuple[bool, str]:
    if IS_WIN:
        principal = _get_windows_user_principal()
        if not principal:
            return False, "unable to determine current Windows user SID"
        grant = f"{principal}:(OI)(CI)(F)" if is_dir else f"{principal}:(F)"
        sys_grant = "*S-1-5-18:(OI)(CI)(F)" if is_dir else "*S-1-5-18:(F)"
        proc = subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", grant, sys_grant],
            capture_output=True,
            text=True,
            encoding=locale.getpreferredencoding(False),
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode != 0:
            msg = (proc.stderr or proc.stdout).strip()[:200]
            return False, f"icacls failed (rc={proc.returncode}): {msg}"
        return True, ""
    try:
        os.chmod(path, 0o700 if is_dir else 0o600)
        return True, ""
    except OSError as exc:
        return False, f"chmod failed: {exc}"


def _write_env_atomic(env_file: Path, managed: dict[str, str]) -> tuple[bool, str]:
    managed_order = list(managed.keys())
    managed_set = set(managed_order)
    seen: set[str] = set()
    out_lines: list[str] = []

    if env_file.is_file():
        existing_lines = env_file.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        for ln in existing_lines:
            stripped = ln.strip()
            bare = stripped[7:].strip() if stripped.startswith("export ") else stripped
            if "=" in bare and not bare.startswith("#"):
                k = bare.split("=", 1)[0].strip()
                if k in managed_set:
                    if k not in seen:
                        out_lines.append(f"{k}={managed[k]}")
                        seen.add(k)
                    continue
            out_lines.append(ln)
    else:
        out_lines.append("# Generated by local-agent-gateway-kit init.py - KEEP PRIVATE")

    for k in managed_order:
        if k not in seen:
            out_lines.append(f"{k}={managed[k]}")

    payload = ("\n".join(out_lines) + "\n").encode("utf-8")
    tmp = env_file.with_name(f".{env_file.name}.{secrets.token_hex(6)}.tmp")
    try:
        if IS_WIN:
            with tmp.open("wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            ok_acl, acl_err = _tighten_acl(tmp)
        else:
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                fh = os.fdopen(fd, "wb")
                fd = -1
                with fh:
                    fh.write(payload)
                    fh.flush()
                    os.fsync(fh.fileno())
            finally:
                if fd >= 0:
                    os.close(fd)
            ok_acl, acl_err = _tighten_acl(tmp)
        os.replace(tmp, env_file)
        return ok_acl, acl_err
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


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
        if proc.returncode != 0:
            return ""
        dns = ((json.loads(proc.stdout).get("Self") or {}).get("DNSName") or "").strip().rstrip(".")
        if dns and dns.endswith(".ts.net"):
            return f"https://{dns}"
    except Exception:
        pass
    return ""


def _prompt(label: str, default: str) -> str:
    val = input(f"{label} [{default}]: ").strip()
    return val if val else default


def _render_template(tmpl_name: str, mapping: dict[str, str], dst: Path) -> Path:
    text = (TEMPLATES_DIR / tmpl_name).read_text(encoding="utf-8")
    is_yaml = dst.suffix.lower() in (".yml", ".yaml")
    for k, v in mapping.items():
        if is_yaml:
            quoted = json.dumps(v, ensure_ascii=False)
            text = text.replace('"{{' + k + '}}"', quoted)
            text = text.replace("'{{" + k + "}}'", quoted)
            text = text.replace("{{" + k + "}}", quoted)
        else:
            text = text.replace("{{" + k + "}}", v)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(text, encoding="utf-8", newline="\n")
    return dst


def _render_unix_service_files(home_dir: Path, gen_dir: Path) -> dict[str, str]:
    py_exe = str(Path(sys.executable).resolve())
    ctl_py = str((GATEWAY_DIR / "task_gateway_ctl.py").resolve())

    def _systemd_quote(val: str) -> str:
        return '"' + val.replace("\\", "\\\\").replace('"', '\\"') + '"'

    systemd_unit = "\n".join(
        [
            "# Install with:",
            "#   mkdir -p ~/.config/systemd/user",
            f"#   cp \"{gen_dir / 'task-gateway.service'}\" ~/.config/systemd/user/task-gateway.service",
            "#   systemctl --user daemon-reload && systemctl --user enable --now task-gateway.service",
            "#   loginctl enable-linger \"$USER\"   # keep running after logout/reboot",
            "",
            "[Unit]",
            "Description=local-agent-gateway-kit Task Gateway",
            "After=network-online.target",
            "",
            "[Service]",
            "Type=simple",
            f"WorkingDirectory={home_dir}",
            f"ExecStart={_systemd_quote(py_exe)} {_systemd_quote(ctl_py)} run --home {_systemd_quote(str(home_dir))}",
            "Restart=on-failure",
            "RestartSec=5",
            "",
            "[Install]",
            "WantedBy=default.target",
            "",
        ]
    )
    systemd_path = gen_dir / "task-gateway.service"
    systemd_path.write_text(systemd_unit, encoding="utf-8", newline="\n")

    launchd_plist = "\n".join(
        [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
            "<!-- Install with:",
            "     mkdir -p ~/Library/LaunchAgents",
            f"     cp '{gen_dir / 'com.lagk.task-gateway.plist'}' ~/Library/LaunchAgents/com.lagk.task-gateway.plist",
            "     launchctl load -w ~/Library/LaunchAgents/com.lagk.task-gateway.plist -->",
            '<plist version="1.0">',
            "<dict>",
            "  <key>Label</key>",
            "  <string>com.lagk.task-gateway</string>",
            "  <key>ProgramArguments</key>",
            "  <array>",
            f"    <string>{xml_escape(py_exe)}</string>",
            f"    <string>{xml_escape(ctl_py)}</string>",
            "    <string>run</string>",
            "    <string>--home</string>",
            f"    <string>{xml_escape(str(home_dir))}</string>",
            "  </array>",
            "  <key>WorkingDirectory</key>",
            f"  <string>{xml_escape(str(home_dir))}</string>",
            "  <key>RunAtLoad</key>",
            "  <true/>",
            "  <key>KeepAlive</key>",
            "  <true/>",
            "  <key>StandardOutPath</key>",
            f"  <string>{xml_escape(str(home_dir / 'logs' / 'launchd_stdout.log'))}</string>",
            "  <key>StandardErrorPath</key>",
            f"  <string>{xml_escape(str(home_dir / 'logs' / 'launchd_stderr.log'))}</string>",
            "</dict>",
            "</plist>",
            "",
        ]
    )
    plist_path = gen_dir / "com.lagk.task-gateway.plist"
    plist_path.write_text(launchd_plist, encoding="utf-8", newline="\n")

    return {
        "systemd_service": str(systemd_path),
        "launchd_plist": str(plist_path),
    }


def _compile_rg_shim(home_dir: Path) -> tuple[bool, str]:
    if not IS_WIN:
        return False, "skipped (Windows-only CreateProcessW shim; Unix uses .ripgreprc)"
    gcc = shutil.which("gcc")
    if not gcc:
        candidates = (
            Path(r"C:\msys64\ucrt64\bin\gcc.exe"),
            Path(r"C:\msys64\mingw64\bin\gcc.exe"),
            Path(r"C:\mingw64\bin\gcc.exe"),
            Path.home() / "scoop" / "shims" / "gcc.exe",
            Path(r"C:\ProgramData\chocolatey\bin\gcc.exe"),
        )
        for cand in candidates:
            if cand.is_file():
                gcc = str(cand)
                break
    if not gcc:
        return False, "skipped (gcc not found on PATH; optional)"
    src = NATIVE_DIR / "rg_shim.c"
    if not src.is_file():
        return False, f"skipped (missing {src})"
    bin_dir = home_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    out_exe = bin_dir / "rg.exe"
    proc = subprocess.run(
        [gcc, "-O2", "-municode", "-Wall", "-Wextra", "-o", str(out_exe), str(src)],
        capture_output=True,
        text=True,
        encoding=locale.getpreferredencoding(False),
        errors="replace",
        timeout=30,
        creationflags=CREATE_NO_WINDOW,
    )
    if proc.returncode != 0:
        return False, f"compile failed: {(proc.stderr or proc.stdout).strip()[:200]}"
    _tighten_acl(out_exe)
    return True, str(out_exe)


def _install_windows_task(home_dir: Path, task_name: str) -> tuple[bool, str]:
    if not TASK_NAME_RE.fullmatch(task_name):
        return False, f"invalid --task-name {task_name!r} (allowed: ^[A-Za-z0-9._-]{{1,64}}$)"
    py_exe = Path(sys.executable)
    pyw = py_exe.with_name("pythonw.exe")
    runner = str(pyw if pyw.is_file() else py_exe)
    ctl = str(GATEWAY_DIR / "task_gateway_ctl.py")

    # Pass all paths and task name via environment variables to avoid PowerShell string interpolation/injection.
    ps = (
        "$ErrorActionPreference = 'Stop';"
        "$argStr = '\"' + $env:LAGK_TASK_CTL + '\" run --home \"' + $env:LAGK_TASK_HOME + '\"';"
        "$act = New-ScheduledTaskAction -Execute $env:LAGK_TASK_RUNNER -Argument $argStr -WorkingDirectory $env:LAGK_TASK_HOME;"
        "$curUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name;"
        "$trig = New-ScheduledTaskTrigger -AtLogOn -User $curUser;"
        "$set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
        "-ExecutionTimeLimit (New-TimeSpan -Days 0) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1);"
        "Register-ScheduledTask -TaskName $env:LAGK_TASK_NAME -Action $act -Trigger $trig -Settings $set -Force | Out-Null;"
    )
    ps_env = os.environ.copy()
    ps_env["LAGK_TASK_RUNNER"] = runner
    ps_env["LAGK_TASK_CTL"] = ctl
    ps_env["LAGK_TASK_HOME"] = str(home_dir)
    ps_env["LAGK_TASK_NAME"] = task_name

    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps],
        capture_output=True,
        text=True,
        encoding=locale.getpreferredencoding(False),
        errors="replace",
        env=ps_env,
        timeout=20,
        creationflags=CREATE_NO_WINDOW,
    )
    if proc.returncode != 0:
        return False, (proc.stderr or proc.stdout).strip()[:250]
    return True, f"Registered Windows Scheduled Task '{task_name}' for current user (runner={runner})"


def _copy_to_clipboard(secret: str) -> bool:
    try:
        if IS_WIN:
            try:
                raw = secret.encode("ascii")
            except UnicodeEncodeError:
                raw = secret.encode("utf-16")
            subprocess.run(
                ["clip"],
                input=raw,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=5,
                creationflags=CREATE_NO_WINDOW,
            )
            return True
        if sys.platform == "darwin" and shutil.which("pbcopy"):
            subprocess.run(
                ["pbcopy"],
                input=secret.encode("utf-8"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=5,
            )
            return True
        if shutil.which("wl-copy"):
            subprocess.run(
                ["wl-copy"],
                input=secret.encode("utf-8"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=5,
            )
            return True
        if shutil.which("xclip"):
            # Redirect stdout/stderr to DEVNULL so xclip's background selection daemon never hangs parent pipes.
            subprocess.run(
                ["xclip", "-selection", "clipboard"],
                input=secret.encode("utf-8"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=5,
            )
            return True
        if shutil.which("xsel"):
            subprocess.run(
                ["xsel", "--clipboard", "--input"],
                input=secret.encode("utf-8"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=5,
            )
            return True
    except Exception:
        pass
    return False


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Initialize local-agent-gateway-kit")
    parser.add_argument("--non-interactive", action="store_true", help="Run without prompts")
    parser.add_argument("--home", default="", help="Isolated control-plane dir (default: ~/.local-agent-gateway)")
    parser.add_argument("--workspace", default="", help="Hard-jailed code workspace root")
    parser.add_argument(
        "--public-url",
        "--funnel-url",
        dest="funnel_url",
        default="",
        help="Public HTTPS URL (Tailscale Funnel https://*.ts.net or Cloudflare Quick Tunnel https://*.trycloudflare.com)",
    )
    parser.add_argument("--port", type=int, default=8787, help="Loopback bind port (default: 8787)")
    parser.add_argument("--lsm-url", default="", help="Optional Track-2 local-shell-mcp URL (renders lsm-config.yaml + cloudflared.yml)")
    parser.add_argument("--rotate-token", action="store_true", help="Force generating a new 64-hex Bearer token")
    parser.add_argument("--skip-shim", action="store_true", help="Skip compiling native Windows rg.exe shim")
    parser.add_argument("--install-service", action="store_true", help="Register Windows Scheduled Task (or show Unix service install commands)")
    parser.add_argument("--task-name", default="LAGK-Task-Gateway", help="Windows Scheduled Task name")
    parser.add_argument("--copy-token", action="store_true", help="Copy TASK_GATEWAY_TOKEN directly to clipboard")
    parser.add_argument("--allow-self-workspace", action="store_true", help="Allow pointing --workspace at local-agent-gateway-kit itself")
    args = parser.parse_args(argv)

    default_home = str((Path.home() / ".local-agent-gateway").resolve())
    cwd_res = Path.cwd().resolve()
    cwd_is_repo = os.path.normcase(str(cwd_res)) == os.path.normcase(str(REPO_ROOT.resolve()))
    default_ws = "" if cwd_is_repo else str(cwd_res)
    default_url = _detect_tailscale_url() or "https://YOUR-HOST.YOUR-TAILNET.ts.net"

    if args.non_interactive:
        home_raw = _reject_control_chars("--home", args.home or default_home)
        if not args.workspace.strip():
            raise SystemExit(
                "[ACTION REQUIRED] No --workspace folder specified.\n"
                "Do NOT default to local-agent-gateway-kit itself.\n"
                "Ask the user which local code folder this gateway should act on:\n"
                "  - Single project folder (strictest isolation): e.g. D:\\Projects\\my-app or ~/code/my-app\n"
                "  - Multi-project parent folder (multiple repos): e.g. D:\\Projects or ~/code\n"
                'Then re-run: python init.py --non-interactive --workspace "<USER_CHOSEN_FOLDER>"'
            )
        ws_raw = _reject_control_chars("--workspace", args.workspace)
        funnel_url = _reject_control_chars("--funnel-url", (args.funnel_url or default_url).strip().rstrip("/"))
        port = _validate_port(args.port)
        lsm_url = _reject_control_chars("--lsm-url", args.lsm_url.strip().rstrip("/"))
    else:
        print("=== local-agent-gateway-kit Setup Wizard ===\n")
        home_raw = _reject_control_chars("home", _prompt("1. Isolated control-plane dir (outside workspace)", args.home or default_home))
        ws_default = args.workspace.strip() or default_ws
        while True:
            if ws_default:
                ws_in = _prompt("2. Target code folder to expose (single project or multi-project root)", ws_default)
            else:
                ws_in = input(
                    "2. Target code folder to expose (single project e.g. D:\\Projects\\my-app, or parent dir e.g. D:\\Projects): "
                ).strip()
            if ws_in:
                ws_raw = _reject_control_chars("workspace", ws_in)
                break
            print("   Please enter the code folder path you want agents to access (not local-agent-gateway-kit itself).")
        funnel_url = _reject_control_chars(
            "public-url",
            _prompt(
                "3. Public HTTPS URL (Tailscale Funnel or Cloudflare Quick Tunnel; Enter to fill later)",
                args.funnel_url or default_url,
            ).rstrip("/"),
        )
        port = _validate_port(_prompt("4. Local loopback port", str(args.port)))
        lsm_url = _reject_control_chars("--lsm-url", args.lsm_url.strip().rstrip("/"))

    _reject_control_chars("--task-name", args.task_name)
    home_dir = Path(home_raw).expanduser().resolve()
    workspace_root = Path(ws_raw).expanduser().resolve()

    if workspace_root == workspace_root.parent or workspace_root == Path.home().resolve():
        raise SystemExit(
            f"[ERROR] Refusing to expose filesystem root or user home directory ({workspace_root}) as workspace root. "
            "Pick a dedicated code project or projects parent directory instead."
        )
    if not args.allow_self_workspace and os.path.normcase(str(workspace_root)) == os.path.normcase(str(REPO_ROOT.resolve())):
        raise SystemExit(
            f"[ACTION REQUIRED] Target --workspace ({workspace_root}) points to local-agent-gateway-kit itself.\n"
            "Ask the user which of THEIR code project folders should be exposed (e.g. D:\\Projects\\my-app or ~/code),\n"
            "then re-run with --workspace \"<USER_CHOSEN_FOLDER>\" (or pass --allow-self-workspace if intentional)."
        )

    if home_dir == home_dir.parent or home_dir == Path.home().resolve():
        raise SystemExit(
            f"[ERROR] Refusing to use filesystem root or user home directory ({home_dir}) as control plane."
        )
    try:
        home_dir.relative_to(workspace_root)
        raise SystemExit(
            f"[ERROR] Refusing to place control plane ({home_dir}) inside workspace root ({workspace_root})."
        )
    except ValueError:
        pass
    try:
        workspace_root.relative_to(home_dir)
        raise SystemExit(
            f"[ERROR] Refusing to place workspace root ({workspace_root}) inside control plane ({home_dir})."
        )
    except ValueError:
        pass

    home_dir.mkdir(parents=True, exist_ok=True)
    for sub in ("state", "logs", "generated"):
        (home_dir / sub).mkdir(parents=True, exist_ok=True)
    acl_warnings: list[str] = []
    ok_dir_acl, dir_acl_err = _tighten_acl(home_dir, is_dir=True)
    if not ok_dir_acl:
        acl_warnings.append(f"home_dir: {dir_acl_err}")

    env_file = home_dir / "gateway.env"
    existing = cfg.parse_env_file(env_file)
    token = existing.get("TASK_GATEWAY_TOKEN", "").strip()
    token_created = False
    if args.rotate_token or not _is_strong_token(token):
        token = secrets.token_hex(32)
        token_created = True

    managed_env = {
        "TASK_GATEWAY_TOKEN": token,
        "TASK_GATEWAY_PORT": str(port),
        "TASK_GATEWAY_WORKSPACE_ROOT": str(workspace_root),
        "TASK_GATEWAY_PUBLIC_URL": funnel_url,
        "LAGK_HOME": str(home_dir),
    }
    ok_env_acl, env_acl_err = _write_env_atomic(env_file, managed_env)
    if not ok_env_acl:
        acl_warnings.append(f"gateway.env: {env_acl_err}")

    rg_cfg_dst = home_dir / ".ripgreprc"
    if not rg_cfg_dst.exists():
        rg_cfg_dst.write_text("--max-columns=2048\n--max-columns-preview\n", encoding="utf-8", newline="\n")

    shim_ok, shim_note = (False, "skipped (--skip-shim)") if args.skip_shim else _compile_rg_shim(home_dir)

    init_env = os.environ.copy()
    init_env["LAGK_HOME"] = str(home_dir)
    init_env["LAGK_ENV_FILE"] = str(env_file)
    init_env["TASK_GATEWAY_WORKSPACE_ROOT"] = str(workspace_root)
    subprocess.run([sys.executable, str(GATEWAY_DIR / "session_sync.py"), "render"], env=init_env, capture_output=True, check=True)

    mapping = {
        "FUNNEL_URL": funnel_url,
        "WORKSPACE_ROOT": str(workspace_root),
        "ENV_FILE": str(env_file),
        "LSM_PUBLIC_URL": lsm_url or "https://lsm.example.com",
        "CF_TUNNEL_ID": "YOUR-CLOUDFLARE-TUNNEL-UUID",
        "CF_CREDENTIALS_FILE": str(Path.home() / ".cloudflared" / "YOUR-TUNNEL-UUID.json"),
        "CF_HOSTNAME": (lsm_url.replace("https://", "").replace("http://", "").split("/")[0] if lsm_url else "lsm.example.com"),
    }

    gen_dir = home_dir / "generated"
    generated: dict[str, str] = {
        "gemini_skill": str(_render_template("local-architect-skill.tmpl.md", mapping, gen_dir / "local-architect-skill.md"))
    }
    generated.update(_render_unix_service_files(home_dir, gen_dir))
    if lsm_url:
        generated["lsm_config"] = str(_render_template("lsm-config.example.yaml", mapping, gen_dir / "lsm-config.yaml"))
        generated["cloudflared"] = str(_render_template("cloudflared.example.yml", mapping, gen_dir / "cloudflared.yml"))

    svc_note = "not requested"
    if args.install_service:
        if IS_WIN:
            ok_svc, svc_note = _install_windows_task(home_dir, args.task_name)
            if not ok_svc:
                svc_note = f"WARN: {svc_note}"
        elif sys.platform == "darwin":
            svc_note = f"generated LaunchAgent plist at {generated['launchd_plist']}; install with launchctl load -w"
        else:
            svc_note = f"generated systemd --user unit at {generated['systemd_service']}; install and run loginctl enable-linger"

    real_rg = cfg.find_real_rg(home_dir / "bin")
    quick_trial_cmd = f"cloudflared tunnel --url http://127.0.0.1:{port} --protocol http2"
    permanent_funnel_cmd = f"tailscale funnel --bg {port}"
    mcp_endpoint = f"{funnel_url}/mcp"
    summary = {
        "ok": True,
        "home_dir": str(home_dir),
        "env_file": str(env_file),
        "acl_hardened": len(acl_warnings) == 0,
        "acl_warnings": acl_warnings,
        "token_status": "generated_64hex" if token_created else "preserved_existing",
        "token_copied_to_clipboard": _copy_to_clipboard(token) if args.copy_token else False,
        "workspace_root": str(workspace_root),
        "public_url": funnel_url,
        "mcp_url": mcp_endpoint,
        "funnel_url": funnel_url,
        "port": port,
        "real_rg_detected": real_rg or "NOT_FOUND (optional; /v1/files/search uses built-in Python fallback)",
        "search_engine": "rg" if real_rg else "python",
        "tunnel_options": {
            "tailscale_detected": bool(shutil.which("tailscale")),
            "cloudflared_detected": bool(shutil.which("cloudflared")),
            "quick_trial_cmd": quick_trial_cmd,
            "permanent_funnel_cmd": permanent_funnel_cmd,
        },
        "rg_shim": {"compiled": shim_ok, "detail": shim_note},
        "service": svc_note,
        "generated_files": generated,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print("\nNext steps:")
    print(f"  1. Verify locally  : python {REPO_ROOT / 'verify.py'} --home \"{home_dir}\" --spawn-temp")
    print(f"  2. Start gateway   : python {GATEWAY_DIR / 'task_gateway_ctl.py'} run --home \"{home_dir}\"")
    print("  3. Expose HTTPS (pick one):")
    print(f"     - Quick trial (no account needed) : {quick_trial_cmd}")
    print(f"     - Permanent HTTPS (recommended)   : {permanent_funnel_cmd}")
    print(f"  4. Connect Custom MCP (recommended)  : {mcp_endpoint}")
    print("     (Supports OAuth 2.1 PKCE consent in Gemini/Claude Web AND static Bearer header in Cursor/Claude Code/Antigravity)")
    print(f"  5. Or Gemini Task Skill (HTTP REST)  : {generated['gemini_skill']}")


if __name__ == "__main__":
    main()
