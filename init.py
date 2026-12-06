#!/usr/bin/env python3
"""
One-Command Setup Wizard for local-agent-gateway-kit (init.py)

Generates an isolated control plane outside your workspace, a 64-hex Bearer token
with tight file permissions, optional native Windows `rg.exe` 64 KiB guard shim,
SQLite session store, and a copy-pasteable `local-architect` Gemini Skill.

Usage:
  python init.py
  python init.py --non-interactive --home ~/.local-agent-gateway --workspace /path/to/code --funnel-url https://my-pc.tailxxxxx.ts.net
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

REPO_ROOT = Path(__file__).resolve().parent
GATEWAY_DIR = REPO_ROOT / "gateway"
TEMPLATES_DIR = REPO_ROOT / "templates"
NATIVE_DIR = REPO_ROOT / "native"
IS_WIN = sys.platform == "win32"

if str(GATEWAY_DIR) not in sys.path:
    sys.path.insert(0, str(GATEWAY_DIR))

import config as cfg  # noqa: E402


def _tighten_acl(path: Path, *, is_dir: bool = False) -> None:
    if IS_WIN:
        user = os.environ.get("USERNAME", "")
        if not user:
            return
        grant = f"{user}:(OI)(CI)(F)" if is_dir else f"{user}:(F)"
        sys_grant = "SYSTEM:(OI)(CI)(F)" if is_dir else "SYSTEM:(F)"
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", grant, sys_grant],
            capture_output=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    else:
        try:
            os.chmod(path, 0o700 if is_dir else 0o600)
        except OSError:
            pass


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
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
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
    for k, v in mapping.items():
        text = text.replace("{{" + k + "}}", v)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(text, encoding="utf-8", newline="\n")
    return dst


def _compile_rg_shim(home_dir: Path) -> tuple[bool, str]:
    if not IS_WIN:
        return False, "skipped (Windows-only CreateProcessW shim; Unix uses .ripgreprc)"
    gcc = shutil.which("gcc")
    if not gcc:
        for cand in (Path(r"D:\mingw64\mingw64\bin\gcc.exe"), Path(r"C:\msys64\mingw64\bin\gcc.exe")):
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
        encoding="utf-8",
        errors="replace",
        timeout=30,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if proc.returncode != 0:
        return False, f"compile failed: {(proc.stderr or proc.stdout).strip()[:200]}"
    _tighten_acl(out_exe)
    return True, str(out_exe)


def _install_windows_task(home_dir: Path, task_name: str) -> tuple[bool, str]:
    py_exe = Path(sys.executable)
    pyw = py_exe.with_name("pythonw.exe")
    runner = str(pyw if pyw.is_file() else py_exe)
    ctl = str(GATEWAY_DIR / "task_gateway_ctl.py")
    ps = (
        f"$act = New-ScheduledTaskAction -Execute '{runner}' -Argument '\"{ctl}\" run --home \"{home_dir}\"' -WorkingDirectory '{home_dir}';"
        f"$trig = New-ScheduledTaskTrigger -AtLogOn;"
        f"$set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
        f"-ExecutionTimeLimit (New-TimeSpan -Days 0) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1);"
        f"Register-ScheduledTask -TaskName '{task_name}' -Action $act -Trigger $trig -Settings $set -Force | Out-Null;"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if proc.returncode != 0:
        return False, (proc.stderr or proc.stdout).strip()[:250]
    return True, f"Registered Windows Scheduled Task '{task_name}' (runner={runner})"


def _copy_to_clipboard(secret: str) -> bool:
    try:
        if IS_WIN:
            subprocess.run(["clip"], input=secret.encode("utf-16-le"), check=True)
            return True
        if sys.platform == "darwin" and shutil.which("pbcopy"):
            subprocess.run(["pbcopy"], input=secret.encode("utf-8"), check=True)
            return True
        if shutil.which("xclip"):
            subprocess.run(["xclip", "-selection", "clipboard"], input=secret.encode("utf-8"), check=True)
            return True
    except Exception:
        pass
    return False


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Initialize local-agent-gateway-kit")
    parser.add_argument("--non-interactive", action="store_true", help="Run without prompts")
    parser.add_argument("--home", default="", help="Isolated control-plane dir (default: ~/.local-agent-gateway)")
    parser.add_argument("--workspace", default="", help="Hard-jailed code workspace root")
    parser.add_argument("--funnel-url", default="", help="Tailscale Funnel HTTPS URL")
    parser.add_argument("--port", type=int, default=8787, help="Loopback bind port (default: 8787)")
    parser.add_argument("--lsm-url", default="", help="Optional Track-2 local-shell-mcp URL (renders lsm-config.yaml + cloudflared.yml)")
    parser.add_argument("--rotate-token", action="store_true", help="Force generating a new 64-hex Bearer token")
    parser.add_argument("--skip-shim", action="store_true", help="Skip compiling native Windows rg.exe shim")
    parser.add_argument("--install-service", action="store_true", help="Register Windows Scheduled Task")
    parser.add_argument("--task-name", default="LAGK-Task-Gateway", help="Windows Scheduled Task name")
    parser.add_argument("--copy-token", action="store_true", help="Copy TASK_GATEWAY_TOKEN directly to clipboard")
    args = parser.parse_args(argv)

    default_home = str((Path.home() / ".local-agent-gateway").resolve())
    default_ws = str(Path.cwd().resolve())
    default_url = _detect_tailscale_url() or "https://YOUR-HOST.YOUR-TAILNET.ts.net"

    if args.non_interactive:
        home_dir = Path(args.home or default_home).expanduser().resolve()
        workspace_root = Path(args.workspace or default_ws).expanduser().resolve()
        funnel_url = (args.funnel_url or default_url).rstrip("/")
        port = args.port
        lsm_url = args.lsm_url.strip().rstrip("/")
    else:
        print("=== local-agent-gateway-kit Setup Wizard ===\n")
        home_dir = Path(_prompt("1. Isolated control-plane dir (outside workspace)", args.home or default_home)).expanduser().resolve()
        workspace_root = Path(_prompt("2. Code workspace root (hard-jailed)", args.workspace or default_ws)).expanduser().resolve()
        funnel_url = _prompt("3. Tailscale Funnel HTTPS URL", args.funnel_url or default_url).rstrip("/")
        port = int(_prompt("4. Local loopback port", str(args.port)))
        lsm_url = args.lsm_url.strip().rstrip("/")

    try:
        home_dir.relative_to(workspace_root)
        raise SystemExit(
            f"[ERROR] Refusing to place control plane ({home_dir}) inside workspace root ({workspace_root})."
        )
    except ValueError:
        pass

    home_dir.mkdir(parents=True, exist_ok=True)
    for sub in ("state", "logs", "generated"):
        (home_dir / sub).mkdir(parents=True, exist_ok=True)
    _tighten_acl(home_dir, is_dir=True)

    env_file = home_dir / "gateway.env"
    existing = cfg.parse_env_file(env_file)
    token = existing.get("TASK_GATEWAY_TOKEN", "").strip()
    token_created = False
    if args.rotate_token or len(token) < 24:
        token = secrets.token_hex(32)
        token_created = True

    env_file.write_text(
        "\n".join(
            [
                "# Generated by local-agent-gateway-kit init.py - KEEP PRIVATE",
                f"TASK_GATEWAY_TOKEN={token}",
                f"TASK_GATEWAY_PORT={port}",
                f"TASK_GATEWAY_WORKSPACE_ROOT={workspace_root}",
                f"TASK_GATEWAY_PUBLIC_URL={funnel_url}",
                f"LAGK_HOME={home_dir}",
                "",
            ]
        ),
        encoding="utf-8",
        newline="\n",
    )
    _tighten_acl(env_file)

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
    if lsm_url:
        generated["lsm_config"] = str(_render_template("lsm-config.example.yaml", mapping, gen_dir / "lsm-config.yaml"))
        generated["cloudflared"] = str(_render_template("cloudflared.example.yml", mapping, gen_dir / "cloudflared.yml"))

    svc_note = "not requested"
    if args.install_service:
        if IS_WIN:
            ok_svc, svc_note = _install_windows_task(home_dir, args.task_name)
            if not ok_svc:
                svc_note = f"WARN: {svc_note}"
        else:
            svc_note = "see README.md systemd snippet for Linux/macOS service setup"

    summary = {
        "ok": True,
        "home_dir": str(home_dir),
        "env_file": str(env_file),
        "token_status": "generated_64hex" if token_created else "preserved_existing",
        "token_copied_to_clipboard": _copy_to_clipboard(token) if args.copy_token else False,
        "workspace_root": str(workspace_root),
        "funnel_url": funnel_url,
        "port": port,
        "real_rg_detected": cfg.find_real_rg(home_dir / "bin") or "NOT_FOUND",
        "rg_shim": {"compiled": shim_ok, "detail": shim_note},
        "service": svc_note,
        "generated_files": generated,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print("\nNext steps:")
    print(f"  1. Verify locally  : python {REPO_ROOT / 'verify.py'} --home \"{home_dir}\" --spawn-temp")
    print(f"  2. Start gateway   : python {GATEWAY_DIR / 'task_gateway_ctl.py'} run --home \"{home_dir}\"")
    print(f"  3. Expose Funnel   : tailscale funnel --bg {port}")
    print(f"  4. Paste Skill     : {generated['gemini_skill']}")


if __name__ == "__main__":
    main()
