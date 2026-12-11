#!/usr/bin/env python3
"""
Cross-platform OS background service manager for GemBridge (`gembridge service`).

Supports:
- Windows Task Scheduler (env-var PowerShell, prefers pythonw.exe)
- macOS launchd (~/Library/LaunchAgents/*.plist + launchctl bootstrap/bootout)
- Linux systemd --user (~/.config/systemd/user/*.service + systemctl --user)

Pure Python 3.11+ stdlib only.
"""

from __future__ import annotations

import json
import locale
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any
from xml.sax.saxutils import escape as xml_escape

try:
    from . import config as cfg
except ImportError:
    import config as cfg  # type: ignore[no-redef]

IS_WIN = sys.platform == "win32"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

DEFAULT_TASK_NAME = "LAGK-Task-Gateway"
DEFAULT_SYSTEMD_UNIT = "task-gateway.service"
DEFAULT_LAUNCHD_LABEL = "com.lagk.task-gateway"
TASK_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

_EPHEMERAL_PATH_MARKERS = (
    "/uv/cache/archive",
    "/.cache/uv/archive",
    "/caches/uv/archive",
    "/uv/cache/environments",
    "/.cache/uv/environments",
    "/caches/uv/environments",
    "/uv/cache/builds",
    "/.cache/uv/builds",
    "/caches/uv/builds",
    "/uv/ephemeral/",
    "/caches/uv/ephemeral/",
    "/uvx/",
)


def _reject_control_chars(label: str, val: str) -> str:
    if any(ch in val for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Invalid {label}: control characters / newlines are not allowed.")
    return val


def validate_task_name(task_name: str) -> str:
    cleaned = _reject_control_chars("--task-name", (task_name or "").strip())
    if not TASK_NAME_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid --task-name {task_name!r} (allowed: ^[A-Za-z0-9._-]{{1,64}}$)")
    return cleaned


def _get_ctl_script() -> Path:
    return (Path(__file__).resolve().parent / "task_gateway_ctl.py").resolve()


def _get_service_python(*, prefer_pythonw: bool = True, platform: str | None = None) -> str:
    """Return interpreter path without resolving venv symlinks away."""
    plat = platform or sys.platform
    exe = Path(os.path.abspath(sys.executable))
    if plat == "win32" and prefer_pythonw:
        pyw = exe.with_name("pythonw.exe")
        if pyw.is_file():
            return str(pyw)
    return str(exe)


def _powershell_exe() -> str:
    found = shutil.which("powershell")
    if found:
        return found
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    cand = os.path.join(sys_root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    return cand if os.path.isfile(cand) else "powershell"


def is_ephemeral_python(exe: str | Path | None = None) -> tuple[bool, str]:
    """
    Detect whether the Python interpreter (or packaged module when exe is None)
    lives in an ephemeral uvx/uv cache directory that will disappear later.
    """
    candidates: list[str] = []
    if exe is not None:
        raw = str(exe)
        candidates.append(raw)
        try:
            candidates.append(str(Path(raw).resolve(strict=False)))
        except OSError:
            pass
    else:
        candidates.append(sys.executable)
        try:
            candidates.append(str(Path(sys.executable).resolve(strict=False)))
        except OSError:
            pass
        try:
            candidates.append(str(Path(__file__).resolve(strict=False)))
        except OSError:
            pass

    for cand in candidates:
        norm = cand.replace("\\", "/").lower()
        if "/uv/tools/" in norm:
            continue
        if any(marker in norm for marker in _EPHEMERAL_PATH_MARKERS):
            return (
                True,
                f"Detected ephemeral uvx cache interpreter/package ({cand}). "
                "Background OS services cannot rely on temporary uvx caches. "
                "Install persistently first via 'uv tool install gembridge' or 'pip install gembridge', "
                "then re-run 'gembridge service install'.",
            )
    return False, ""


def _systemd_unit_name(task_name: str) -> str:
    clean = validate_task_name(task_name)
    if clean == DEFAULT_TASK_NAME:
        return DEFAULT_SYSTEMD_UNIT
    low = clean.lower()
    return low if low.endswith(".service") else f"{low}.service"


def _launchd_label(task_name: str) -> str:
    clean = validate_task_name(task_name)
    if clean == DEFAULT_TASK_NAME:
        return DEFAULT_LAUNCHD_LABEL
    low = clean.lower()
    return low if "." in low else f"com.lagk.{low}"


def _systemd_quote(val: str) -> str:
    return '"' + val.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render_systemd_unit(
    home_dir: Path,
    *,
    task_name: str = DEFAULT_TASK_NAME,
    python_exe: str | None = None,
    ctl_script: Path | None = None,
    generated_path: Path | None = None,
) -> str:
    unit_name = _systemd_unit_name(task_name)
    home_str = _reject_control_chars("--home", str(home_dir.expanduser().resolve()))
    py_exe = _reject_control_chars("python_exe", python_exe or _get_service_python(prefer_pythonw=False, platform="linux"))
    ctl_py = _reject_control_chars("ctl_script", str((ctl_script or _get_ctl_script()).resolve()))
    src_hint = str(generated_path) if generated_path else f"~/.config/systemd/user/{unit_name}"
    return "\n".join(
        [
            "# Install with:",
            "#   mkdir -p ~/.config/systemd/user",
            f'#   cp "{src_hint}" ~/.config/systemd/user/{unit_name}',
            f"#   systemctl --user daemon-reload && systemctl --user enable --now {unit_name}",
            '#   loginctl enable-linger "$USER"   # keep running after logout/reboot',
            "",
            "[Unit]",
            "Description=GemBridge MCP & Task Gateway",
            "After=network-online.target",
            "",
            "[Service]",
            "Type=simple",
            f"WorkingDirectory={home_str}",
            f"ExecStart={_systemd_quote(py_exe)} {_systemd_quote(ctl_py)} run --home {_systemd_quote(home_str)}",
            "Restart=on-failure",
            "RestartSec=5",
            "",
            "[Install]",
            "WantedBy=default.target",
            "",
        ]
    )


def render_launchd_plist(
    home_dir: Path,
    *,
    task_name: str = DEFAULT_TASK_NAME,
    python_exe: str | None = None,
    ctl_script: Path | None = None,
    generated_path: Path | None = None,
) -> str:
    label = _launchd_label(task_name)
    home_res = home_dir.expanduser().resolve()
    home_str = _reject_control_chars("--home", str(home_res))
    py_exe = _reject_control_chars("python_exe", python_exe or _get_service_python(prefer_pythonw=False, platform="darwin"))
    ctl_py = _reject_control_chars("ctl_script", str((ctl_script or _get_ctl_script()).resolve()))
    plist_name = f"{label}.plist"
    src_hint = str(generated_path) if generated_path else f"~/Library/LaunchAgents/{plist_name}"
    return "\n".join(
        [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
            "<!-- Install with:",
            "     mkdir -p ~/Library/LaunchAgents",
            f"     cp '{src_hint}' ~/Library/LaunchAgents/{plist_name}",
            f"     launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/{plist_name} -->",
            '<plist version="1.0">',
            "<dict>",
            "  <key>Label</key>",
            f"  <string>{xml_escape(label)}</string>",
            "  <key>ProgramArguments</key>",
            "  <array>",
            f"    <string>{xml_escape(py_exe)}</string>",
            f"    <string>{xml_escape(ctl_py)}</string>",
            "    <string>run</string>",
            "    <string>--home</string>",
            f"    <string>{xml_escape(home_str)}</string>",
            "  </array>",
            "  <key>WorkingDirectory</key>",
            f"  <string>{xml_escape(home_str)}</string>",
            "  <key>RunAtLoad</key>",
            "  <true/>",
            "  <key>KeepAlive</key>",
            "  <true/>",
            "  <key>StandardOutPath</key>",
            f"  <string>{xml_escape(str(home_res / 'logs' / 'launchd_stdout.log'))}</string>",
            "  <key>StandardErrorPath</key>",
            f"  <string>{xml_escape(str(home_res / 'logs' / 'launchd_stderr.log'))}</string>",
            "</dict>",
            "</plist>",
            "",
        ]
    )


def render_windows_task_script(
    home_dir: Path,
    *,
    task_name: str = DEFAULT_TASK_NAME,
    python_exe: str | None = None,
    ctl_script: Path | None = None,
) -> tuple[str, dict[str, str]]:
    clean_name = validate_task_name(task_name)
    home_str = _reject_control_chars("--home", str(home_dir.expanduser().resolve()))
    runner = _reject_control_chars("python_exe", python_exe or _get_service_python(prefer_pythonw=True, platform="win32"))
    ctl = _reject_control_chars("ctl_script", str((ctl_script or _get_ctl_script()).resolve()))
    ps = "\n".join(
        [
            "$ErrorActionPreference = 'Stop'",
            "$argStr = '\"' + $env:LAGK_TASK_CTL + '\" run --home \"' + $env:LAGK_TASK_HOME + '\"'",
            "$act = New-ScheduledTaskAction -Execute $env:LAGK_TASK_RUNNER -Argument $argStr -WorkingDirectory $env:LAGK_TASK_HOME",
            "$curUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name",
            "$trig = New-ScheduledTaskTrigger -AtLogOn -User $curUser",
            "$set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)",
            "Register-ScheduledTask -TaskName $env:LAGK_TASK_NAME -Action $act -Trigger $trig -Settings $set -Force | Out-Null",
        ]
    )
    env_vars = {
        "LAGK_TASK_RUNNER": runner,
        "LAGK_TASK_CTL": ctl,
        "LAGK_TASK_HOME": home_str,
        "LAGK_TASK_NAME": clean_name,
    }
    return ps, env_vars


def render_unix_service_files(
    home_dir: Path,
    gen_dir: Path,
    *,
    task_name: str = DEFAULT_TASK_NAME,
) -> dict[str, str]:
    """Write systemd + launchd service templates into gen_dir (used by init.py)."""
    gen_dir.mkdir(parents=True, exist_ok=True)
    unit_name = _systemd_unit_name(task_name)
    label = _launchd_label(task_name)
    systemd_path = gen_dir / unit_name
    plist_path = gen_dir / f"{label}.plist"
    systemd_path.write_text(
        render_systemd_unit(home_dir, task_name=task_name, generated_path=systemd_path),
        encoding="utf-8",
        newline="\n",
    )
    plist_path.write_text(
        render_launchd_plist(home_dir, task_name=task_name, generated_path=plist_path),
        encoding="utf-8",
        newline="\n",
    )
    return {
        "systemd_service": str(systemd_path),
        "launchd_plist": str(plist_path),
    }


def _run_ps(ps_script: str, extra_env: dict[str, str], timeout: int = 20) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.update(extra_env)
    return subprocess.run(
        [_powershell_exe(), "-NoProfile", "-Command", ps_script],
        capture_output=True,
        text=True,
        encoding=locale.getpreferredencoding(False),
        errors="replace",
        env=env,
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )


def install_windows_task(
    home_dir: Path,
    task_name: str = DEFAULT_TASK_NAME,
    *,
    dry_run: bool = False,
) -> tuple[bool, str]:
    try:
        ps, env_vars = render_windows_task_script(home_dir, task_name=task_name)
    except ValueError as exc:
        return False, str(exc)
    if dry_run:
        return (
            True,
            f"[DRY-RUN] Would register Windows Scheduled Task '{env_vars['LAGK_TASK_NAME']}' "
            f"(runner={env_vars['LAGK_TASK_RUNNER']}, home={env_vars['LAGK_TASK_HOME']})",
        )
    try:
        proc = _run_ps(ps.replace("\n", "; "), env_vars, timeout=20)
    except Exception as exc:
        return False, f"PowerShell execution failed: {exc}"
    if proc.returncode != 0:
        return False, (proc.stderr or proc.stdout).strip()[:250]
    return (
        True,
        f"Registered Windows Scheduled Task '{env_vars['LAGK_TASK_NAME']}' "
        f"for current user (runner={env_vars['LAGK_TASK_RUNNER']})",
    )


def uninstall_windows_task(task_name: str = DEFAULT_TASK_NAME, *, dry_run: bool = False) -> tuple[bool, str]:
    try:
        clean_name = validate_task_name(task_name)
    except ValueError as exc:
        return False, str(exc)
    if dry_run:
        return True, f"[DRY-RUN] Would unregister Windows Scheduled Task '{clean_name}'"
    ps = (
        "$ErrorActionPreference = 'Stop'; "
        "$t = Get-ScheduledTask -TaskName $env:LAGK_TASK_NAME -ErrorAction SilentlyContinue; "
        "if ($null -eq $t) { Write-Output 'NOT_FOUND' } "
        "else { Stop-ScheduledTask -TaskName $env:LAGK_TASK_NAME -ErrorAction SilentlyContinue; "
        "Unregister-ScheduledTask -TaskName $env:LAGK_TASK_NAME -Confirm:$false; Write-Output 'REMOVED' }"
    )
    try:
        proc = _run_ps(ps, {"LAGK_TASK_NAME": clean_name}, timeout=20)
    except Exception as exc:
        return False, f"PowerShell execution failed: {exc}"
    if proc.returncode != 0:
        return False, (proc.stderr or proc.stdout).strip()[:250]
    if "NOT_FOUND" in (proc.stdout or ""):
        return True, f"Windows Scheduled Task '{clean_name}' was not installed."
    return True, f"Unregistered Windows Scheduled Task '{clean_name}'."


def status_windows_task(task_name: str = DEFAULT_TASK_NAME) -> dict[str, Any]:
    clean_name = validate_task_name(task_name)
    ps = (
        "$t = Get-ScheduledTask -TaskName $env:LAGK_TASK_NAME -ErrorAction SilentlyContinue; "
        "if ($null -eq $t) { '{}' } else { "
        "$act = $t.Actions | Select-Object -First 1; "
        "@{ task_name=$t.TaskName; state=[string]$t.State; execute=[string]$act.Execute; "
        "arguments=[string]$act.Arguments; working_dir=[string]$act.WorkingDirectory } | ConvertTo-Json -Compress }"
    )
    try:
        proc = _run_ps(ps, {"LAGK_TASK_NAME": clean_name}, timeout=15)
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout.strip())
            if isinstance(data, dict) and data.get("task_name"):
                return {
                    "ok": True,
                    "platform": "windows",
                    "manager": "task-scheduler",
                    "name": clean_name,
                    "installed": True,
                    "state": data.get("state", "unknown"),
                    "detail": f"execute={data.get('execute', '')} working_dir={data.get('working_dir', '')}".strip(),
                }
        return {
            "ok": True,
            "platform": "windows",
            "manager": "task-scheduler",
            "name": clean_name,
            "installed": False,
            "state": "not_installed",
            "detail": f"Scheduled Task '{clean_name}' is not installed.",
        }
    except Exception as exc:
        return {
            "ok": True,
            "platform": "windows",
            "manager": "task-scheduler",
            "name": clean_name,
            "installed": False,
            "state": "unknown",
            "detail": f"Unable to query Scheduled Task '{clean_name}': {exc}",
        }


def _launchd_domain() -> str:
    uid = getattr(os, "getuid", lambda: 501)()
    return f"gui/{uid}"


def install_launchd_service(
    home_dir: Path,
    task_name: str = DEFAULT_TASK_NAME,
    *,
    dry_run: bool = False,
) -> tuple[bool, str]:
    try:
        label = _launchd_label(task_name)
        plist_text = render_launchd_plist(home_dir, task_name=task_name)
    except ValueError as exc:
        return False, str(exc)
    plist_path = Path.home() / "Library" / "LaunchAgents" / f"{label}.plist"
    domain = _launchd_domain()
    if dry_run:
        return (
            True,
            f"[DRY-RUN] Would write {plist_path} and run: launchctl bootstrap {domain} {plist_path}",
        )
    (home_dir.expanduser().resolve() / "logs").mkdir(parents=True, exist_ok=True)
    plist_path.parent.mkdir(parents=True, exist_ok=True)
    plist_path.write_text(plist_text, encoding="utf-8", newline="\n")
    launchctl = shutil.which("launchctl")
    if not launchctl:
        return False, f"Wrote {plist_path}, but 'launchctl' was not found on PATH."
    subprocess.run([launchctl, "bootout", f"{domain}/{label}"], capture_output=True, text=True, timeout=10)
    proc = subprocess.run([launchctl, "bootstrap", domain, str(plist_path)], capture_output=True, text=True, timeout=15)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()[:250]
        return False, f"Wrote {plist_path}, but 'launchctl bootstrap' failed: {err}"
    return True, f"Installed and loaded macOS LaunchAgent '{label}' ({plist_path})."


def uninstall_launchd_service(task_name: str = DEFAULT_TASK_NAME, *, dry_run: bool = False) -> tuple[bool, str]:
    try:
        label = _launchd_label(task_name)
    except ValueError as exc:
        return False, str(exc)
    plist_path = Path.home() / "Library" / "LaunchAgents" / f"{label}.plist"
    domain = _launchd_domain()
    if dry_run:
        return True, f"[DRY-RUN] Would run 'launchctl bootout {domain}/{label}' and remove {plist_path}"
    launchctl = shutil.which("launchctl")
    if launchctl:
        res = subprocess.run([launchctl, "bootout", f"{domain}/{label}"], capture_output=True, text=True, timeout=15)
        if res.returncode != 0 and plist_path.is_file():
            subprocess.run([launchctl, "bootout", domain, str(plist_path)], capture_output=True, text=True, timeout=15)
    existed = plist_path.exists()
    plist_path.unlink(missing_ok=True)
    if not existed:
        return True, f"macOS LaunchAgent '{label}' was not installed."
    return True, f"Uninstalled macOS LaunchAgent '{label}' ({plist_path})."


def status_launchd_service(task_name: str = DEFAULT_TASK_NAME) -> dict[str, Any]:
    label = _launchd_label(task_name)
    plist_path = Path.home() / "Library" / "LaunchAgents" / f"{label}.plist"
    domain = _launchd_domain()
    installed = plist_path.is_file()
    state = "not_installed"
    detail = f"Plist {plist_path} does not exist."
    if installed:
        state = "installed"
        detail = f"Plist present at {plist_path}"
        launchctl = shutil.which("launchctl")
        if launchctl:
            try:
                proc = subprocess.run(
                    [launchctl, "print", f"{domain}/{label}"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if proc.returncode == 0:
                    m = re.search(r"state\s*=\s*(\S+)", proc.stdout or "")
                    state = m.group(1) if m else "loaded"
                else:
                    state = "unloaded"
            except Exception as exc:
                detail = f"Plist present at {plist_path} (launchctl check failed: {exc})"
    return {
        "ok": True,
        "platform": "darwin",
        "manager": "launchd",
        "name": label,
        "installed": installed,
        "state": state,
        "path": str(plist_path),
        "detail": detail,
    }


def install_systemd_service(
    home_dir: Path,
    task_name: str = DEFAULT_TASK_NAME,
    *,
    dry_run: bool = False,
) -> tuple[bool, str]:
    try:
        unit_name = _systemd_unit_name(task_name)
        unit_text = render_systemd_unit(home_dir, task_name=task_name)
    except ValueError as exc:
        return False, str(exc)
    unit_path = Path.home() / ".config" / "systemd" / "user" / unit_name
    linger_tip = 'Tip: run `loginctl enable-linger "$USER"` so GemBridge keeps running after logout/reboot.'
    if dry_run:
        return (
            True,
            f"[DRY-RUN] Would write {unit_path} and run: systemctl --user daemon-reload && systemctl --user enable --now {unit_name}\n{linger_tip}",
        )
    unit_path.parent.mkdir(parents=True, exist_ok=True)
    unit_path.write_text(unit_text, encoding="utf-8", newline="\n")
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return False, f"Wrote {unit_path}, but 'systemctl' was not found on PATH."
    for cmd in ([systemctl, "--user", "daemon-reload"], [systemctl, "--user", "enable", "--now", unit_name]):
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()[:250]
            return False, f"Wrote {unit_path}, but '{' '.join(cmd)}' failed: {err}"
    return True, f"Installed and started systemd --user unit '{unit_name}' ({unit_path}).\n{linger_tip}"


def uninstall_systemd_service(task_name: str = DEFAULT_TASK_NAME, *, dry_run: bool = False) -> tuple[bool, str]:
    try:
        unit_name = _systemd_unit_name(task_name)
    except ValueError as exc:
        return False, str(exc)
    unit_path = Path.home() / ".config" / "systemd" / "user" / unit_name
    if dry_run:
        return True, f"[DRY-RUN] Would disable/stop '{unit_name}' and remove {unit_path}"
    systemctl = shutil.which("systemctl")
    if systemctl:
        subprocess.run([systemctl, "--user", "disable", "--now", unit_name], capture_output=True, text=True, timeout=15)
    existed = unit_path.exists()
    unit_path.unlink(missing_ok=True)
    if systemctl:
        subprocess.run([systemctl, "--user", "daemon-reload"], capture_output=True, text=True, timeout=10)
    if not existed:
        return True, f"systemd --user unit '{unit_name}' was not installed."
    return True, f"Uninstalled systemd --user unit '{unit_name}' ({unit_path})."


def status_systemd_service(task_name: str = DEFAULT_TASK_NAME) -> dict[str, Any]:
    unit_name = _systemd_unit_name(task_name)
    unit_path = Path.home() / ".config" / "systemd" / "user" / unit_name
    installed = unit_path.is_file()
    state = "not_installed"
    detail = f"Unit file {unit_path} does not exist."
    if installed:
        state = "installed"
        detail = f"Unit file present at {unit_path}"
        systemctl = shutil.which("systemctl")
        if systemctl:
            try:
                en = subprocess.run([systemctl, "--user", "is-enabled", unit_name], capture_output=True, text=True, timeout=8)
                ac = subprocess.run([systemctl, "--user", "is-active", unit_name], capture_output=True, text=True, timeout=8)
                en_s = (en.stdout or en.stderr).strip() or "unknown"
                ac_s = (ac.stdout or ac.stderr).strip() or "unknown"
                state = f"{ac_s} ({en_s})"
            except Exception as exc:
                detail = f"Unit file present at {unit_path} (systemctl check failed: {exc})"
    return {
        "ok": True,
        "platform": "linux",
        "manager": "systemd-user",
        "name": unit_name,
        "installed": installed,
        "state": state,
        "path": str(unit_path),
        "detail": detail,
    }


def install_service(
    home_dir: Path | None = None,
    *,
    task_name: str = DEFAULT_TASK_NAME,
    dry_run: bool = False,
) -> dict[str, Any]:
    resolved_home = (home_dir.expanduser().resolve() if home_dir else cfg.resolve_home())
    clean_name = validate_task_name(task_name)
    ephemeral, eph_msg = is_ephemeral_python()
    if ephemeral and not dry_run:
        return {
            "ok": False,
            "ephemeral_python": True,
            "home_dir": str(resolved_home),
            "name": clean_name,
            "detail": eph_msg,
        }
    if IS_WIN:
        ok, detail = install_windows_task(resolved_home, clean_name, dry_run=dry_run)
    elif sys.platform == "darwin":
        ok, detail = install_launchd_service(resolved_home, clean_name, dry_run=dry_run)
    else:
        ok, detail = install_systemd_service(resolved_home, clean_name, dry_run=dry_run)
    result: dict[str, Any] = {
        "ok": ok,
        "ephemeral_python": ephemeral,
        "home_dir": str(resolved_home),
        "name": clean_name,
        "dry_run": dry_run,
        "detail": detail,
    }
    if ephemeral:
        result["warning"] = eph_msg
    return result


def uninstall_service(*, task_name: str = DEFAULT_TASK_NAME, dry_run: bool = False) -> dict[str, Any]:
    clean_name = validate_task_name(task_name)
    if IS_WIN:
        ok, detail = uninstall_windows_task(clean_name, dry_run=dry_run)
    elif sys.platform == "darwin":
        ok, detail = uninstall_launchd_service(clean_name, dry_run=dry_run)
    else:
        ok, detail = uninstall_systemd_service(clean_name, dry_run=dry_run)
    return {"ok": ok, "name": clean_name, "dry_run": dry_run, "detail": detail}


def service_status(*, task_name: str = DEFAULT_TASK_NAME) -> dict[str, Any]:
    clean_name = validate_task_name(task_name)
    if IS_WIN:
        return status_windows_task(clean_name)
    if sys.platform == "darwin":
        return status_launchd_service(clean_name)
    return status_systemd_service(clean_name)


def render_service(
    home_dir: Path | None = None,
    *,
    task_name: str = DEFAULT_TASK_NAME,
    target: str | None = None,
) -> dict[str, Any]:
    resolved_home = (home_dir.expanduser().resolve() if home_dir else cfg.resolve_home())
    clean_name = validate_task_name(task_name)
    plat = (target or sys.platform).lower()
    ephemeral, eph_msg = is_ephemeral_python()
    if plat in ("win32", "windows"):
        ps, env_vars = render_windows_task_script(resolved_home, task_name=clean_name)
        env_lines = [f"$env:{k} = '{v.replace(chr(39), chr(39) * 2)}'" for k, v in env_vars.items()]
        content = "# PowerShell Windows Scheduled Task definition (env-var safe)\n" + "\n".join(env_lines) + "\n" + ps + "\n"
        res: dict[str, Any] = {
            "ok": True,
            "platform": "windows",
            "manager": "task-scheduler",
            "name": clean_name,
            "content": content,
            "ephemeral_python": ephemeral,
        }
    elif plat in ("darwin", "macos"):
        label = _launchd_label(clean_name)
        content = render_launchd_plist(resolved_home, task_name=clean_name)
        res = {
            "ok": True,
            "platform": "darwin",
            "manager": "launchd",
            "name": label,
            "target_path": str(Path.home() / "Library" / "LaunchAgents" / f"{label}.plist"),
            "content": content,
            "ephemeral_python": ephemeral,
        }
    else:
        unit_name = _systemd_unit_name(clean_name)
        content = render_systemd_unit(resolved_home, task_name=clean_name)
        res = {
            "ok": True,
            "platform": "linux",
            "manager": "systemd-user",
            "name": unit_name,
            "target_path": str(Path.home() / ".config" / "systemd" / "user" / unit_name),
            "content": content,
            "ephemeral_python": ephemeral,
        }
    if ephemeral:
        res["warning"] = eph_msg
    return res


def run_service_command(
    action: str,
    *,
    home_dir: Path | None = None,
    task_name: str = DEFAULT_TASK_NAME,
    dry_run: bool = False,
) -> int:
    try:
        if action == "install":
            res = install_service(home_dir, task_name=task_name, dry_run=dry_run)
            if res.get("warning"):
                print(f"[WARN] {res['warning']}", file=sys.stderr)
            if not res["ok"]:
                print(f"[ERROR] {res['detail']}", file=sys.stderr)
                return 1
            print(f"[SERVICE] {res['detail']}")
            resolved_home = Path(res["home_dir"])
            if not (resolved_home / "gateway.env").is_file():
                print(f"[WARN] {resolved_home / 'gateway.env'} does not exist yet. Run 'gembridge up' once to initialize config.")
            return 0
        if action == "uninstall":
            res = uninstall_service(task_name=task_name, dry_run=dry_run)
            if not res["ok"]:
                print(f"[ERROR] {res['detail']}", file=sys.stderr)
                return 1
            print(f"[SERVICE] {res['detail']}")
            return 0
        if action == "status":
            st = service_status(task_name=task_name)
            print(f"platform  : {st['platform']} ({st['manager']})")
            print(f"service   : {st['name']}")
            print(f"installed : {'yes' if st['installed'] else 'no'}")
            print(f"state     : {st['state']}")
            if st.get("path"):
                print(f"path      : {st['path']}")
            print(f"detail    : {st['detail']}")
            return 0
        if action == "render":
            res = render_service(home_dir, task_name=task_name)
            if res.get("warning"):
                print(f"[WARN] {res['warning']}", file=sys.stderr)
            print(res["content"], end="")
            return 0
        print(f"[ERROR] Unknown service action: {action}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
