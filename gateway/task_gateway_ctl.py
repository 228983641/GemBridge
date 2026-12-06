#!/usr/bin/env python3
"""
Cross-Platform Supervisor for Task-Gateway (task_gateway_ctl.py)

- Windows: Win32 Named Mutex singleton + Win32 Job Object (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
  so stopping a Scheduled Task always reaps child server processes cleanly with zero port orphans.
- Linux / macOS: fcntl exclusive lockfile + process group termination.

Usage:
  python gateway/task_gateway_ctl.py run
  python gateway/task_gateway_ctl.py status
  python gateway/task_gateway_ctl.py stop
  python gateway/task_gateway_ctl.py rotate-token
"""

from __future__ import annotations

import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

# Allow passing `--home <dir>` before/after subcommand (used by Windows Scheduled Task launcher)
for _i, _arg in enumerate(list(sys.argv)):
    if _arg == "--home" and _i + 1 < len(sys.argv):
        os.environ["LAGK_HOME"] = str(Path(sys.argv[_i + 1]).expanduser().resolve())
        del sys.argv[_i : _i + 2]
        break

import config as cfg  # noqa: E402

HOME_DIR = cfg.resolve_home()
ENV_FILE = cfg.resolve_env_file(HOME_DIR)
STATE_DIR = HOME_DIR / "state"
LOG_DIR = HOME_DIR / "logs"
PID_FILE = STATE_DIR / "task_gateway.pid"
STATE_DIR.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True, exist_ok=True)

BIND_PORT = cfg.get_bind_port(HOME_DIR)
LOCAL_HEALTH = f"http://127.0.0.1:{BIND_PORT}/health"
IS_WIN = sys.platform == "win32"

if IS_WIN:
    import ctypes
    from ctypes import wintypes

    JOB_OBJECT_EXTENDED_LIMIT_INFO = 9
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _KERNEL32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    _KERNEL32.CreateMutexW.restype = wintypes.HANDLE
    _KERNEL32.CloseHandle.argtypes = [wintypes.HANDLE]
    _KERNEL32.CloseHandle.restype = wintypes.BOOL
    _KERNEL32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    _KERNEL32.CreateJobObjectW.restype = wintypes.HANDLE
    _KERNEL32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    _KERNEL32.SetInformationJobObject.restype = wintypes.BOOL
    _KERNEL32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _KERNEL32.AssignProcessToJobObject.restype = wintypes.BOOL


def _setup_log() -> logging.Logger:
    lg = logging.getLogger("task-gateway-ctl")
    lg.setLevel(logging.INFO)
    if not lg.handlers:
        h = RotatingFileHandler(LOG_DIR / "task_gateway_ctl.log", maxBytes=2 * 1024 * 1024, backupCount=2, encoding="utf-8")
        h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        lg.addHandler(h)
    return lg


def _tighten_permissions(path: Path) -> None:
    if IS_WIN:
        user = os.environ.get("USERNAME", "")
        if user:
            subprocess.run(
                ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(F)", "SYSTEM:(F)"],
                capture_output=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
    else:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _acquire_singleton():
    if IS_WIN:
        mutex_name = rf"Local\LAGK-Task-Gateway-{BIND_PORT}-Singleton"
        h = _KERNEL32.CreateMutexW(None, False, mutex_name)
        if not h:
            return None
        if ctypes.get_last_error() == 183:
            _KERNEL32.CloseHandle(h)
            return None
        return h
    import fcntl

    lock_f = (STATE_DIR / f"task_gateway_{BIND_PORT}.lock").open("a+", encoding="utf-8")
    try:
        fcntl.flock(lock_f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return lock_f
    except OSError:
        lock_f.close()
        return None


def _release_singleton(handle) -> None:
    if not handle:
        return
    if IS_WIN:
        _KERNEL32.CloseHandle(handle)
    else:
        try:
            handle.close()
        except Exception:
            pass


def _create_win_job():
    if not IS_WIN:
        return None
    h = _KERNEL32.CreateJobObjectW(None, None)
    if not h:
        return None
    info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not _KERNEL32.SetInformationJobObject(h, JOB_OBJECT_EXTENDED_LIMIT_INFO, ctypes.byref(info), ctypes.sizeof(info)):
        _KERNEL32.CloseHandle(h)
        return None
    return h


def _http_code(url: str, timeout: float = 2.5) -> int:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "lagk-ctl/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return 0


def _python_exe() -> str:
    exe = Path(sys.executable)
    if IS_WIN and exe.name.lower() == "pythonw.exe":
        cand = exe.with_name("python.exe")
        if cand.exists():
            return str(cand)
    return str(exe)


def run_forever() -> None:
    lg = _setup_log()
    if not ENV_FILE.exists():
        raise FileNotFoundError(f"Missing {ENV_FILE}. Run `python init.py` first.")
    lock = _acquire_singleton()
    if not lock:
        lg.warning("Another Task-Gateway instance is already running on port %d; exiting.", BIND_PORT)
        sys.exit(0)

    h_job = _create_win_job()
    failures = 0
    backoff = 2.0
    child_env = os.environ.copy()
    child_env["LAGK_HOME"] = str(HOME_DIR)
    child_env["LAGK_ENV_FILE"] = str(ENV_FILE)

    try:
        while True:
            t_start = time.monotonic()
            kwargs: dict = {
                "cwd": str(HOME_DIR),
                "env": child_env,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
            }
            if IS_WIN:
                kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            else:
                kwargs["start_new_session"] = True
            proc = subprocess.Popen([_python_exe(), str(SCRIPT_DIR / "task_gateway.py")], **kwargs)
            if h_job:
                _KERNEL32.AssignProcessToJobObject(h_job, int(proc._handle))
            PID_FILE.write_text(json.dumps({"supervisor_pid": os.getpid(), "server_pid": proc.pid, "port": BIND_PORT}), encoding="utf-8")
            lg.info("Started task_gateway.py PID=%d (port=%d)", proc.pid, BIND_PORT)
            rc = proc.wait()
            alive_for = time.monotonic() - t_start
            if alive_for >= 120.0:
                failures = 0
                backoff = 2.0
            else:
                failures += 1
            lg.warning("task_gateway.py exited rc=%s after %.1fs (failures=%d)", rc, alive_for, failures)
            if failures >= 5:
                lg.error("Too many rapid crashes; exiting non-zero for service restart.")
                sys.exit(1)
            time.sleep(backoff)
            backoff = min(60.0, backoff * 2)
    finally:
        PID_FILE.unlink(missing_ok=True)
        if h_job:
            _KERNEL32.CloseHandle(h_job)
        _release_singleton(lock)


def stop() -> None:
    if PID_FILE.exists():
        try:
            data = json.loads(PID_FILE.read_text(encoding="utf-8"))
        except Exception:
            data = {}
        for k in ("server_pid", "supervisor_pid"):
            pid = int(data.get(k) or 0)
            if pid <= 0:
                continue
            if IS_WIN:
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            else:
                try:
                    os.killpg(os.getpgid(pid), signal.SIGTERM)
                except OSError:
                    try:
                        os.kill(pid, signal.SIGTERM)
                    except OSError:
                        pass
        PID_FILE.unlink(missing_ok=True)
    print("[STOP] Task-Gateway stopped.")


def status() -> None:
    pid_info = {}
    if PID_FILE.exists():
        try:
            pid_info = json.loads(PID_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    code = _http_code(LOCAL_HEALTH)
    print(f"home          : {HOME_DIR}")
    print(f"pid_info      : {pid_info or 'NONE'}")
    print(f"local /health : {code} ({LOCAL_HEALTH})")


def rotate_token() -> None:
    if not ENV_FILE.exists():
        raise FileNotFoundError(f"Missing {ENV_FILE}. Run `python init.py` first.")
    new_tok = secrets.token_hex(32)
    lines = ENV_FILE.read_text(encoding="utf-8").splitlines()
    replaced = False
    out: list[str] = []
    for ln in lines:
        if ln.strip().startswith("TASK_GATEWAY_TOKEN="):
            out.append(f"TASK_GATEWAY_TOKEN={new_tok}")
            replaced = True
        else:
            out.append(ln)
    if not replaced:
        out.insert(0, f"TASK_GATEWAY_TOKEN={new_tok}")
    ENV_FILE.write_text("\n".join(out) + "\n", encoding="utf-8")
    _tighten_permissions(ENV_FILE)
    print(f"Rotated TASK_GATEWAY_TOKEN in {ENV_FILE} (secret hidden). Restart Task-Gateway to apply.")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "run":
        run_forever()
    elif cmd == "stop":
        stop()
    elif cmd == "status":
        status()
    elif cmd == "rotate-token":
        rotate_token()
    else:
        print("Usage: python gateway/task_gateway_ctl.py [run|status|stop|rotate-token]")
        sys.exit(1)
