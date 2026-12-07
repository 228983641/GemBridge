#!/usr/bin/env python3
"""
Cross-Platform Supervisor for Task-Gateway (task_gateway_ctl.py)

- Windows: Win32 Named Mutex singleton + Win32 Job Object (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
  with CREATE_SUSPENDED -> AssignProcessToJobObject -> ResumeThread so stopping a Scheduled
  Task always reaps child server processes cleanly with zero port orphans.
- Linux / macOS: fcntl exclusive lockfile + SIGTERM/SIGINT handler + child process group cleanup.

Usage:
  python gateway/task_gateway_ctl.py [run|status|stop|restart|rotate-token] [--home DIR]
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
import io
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

import config as cfg  # noqa: E402

IS_WIN = sys.platform == "win32"
STDERR_MAX_BYTES = 2 * 1024 * 1024
_LOOPBACK_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

if IS_WIN:
    import ctypes
    from ctypes import wintypes

    JOB_OBJECT_EXTENDED_LIMIT_INFO = 9
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    CREATE_NO_WINDOW = 0x08000000
    CREATE_SUSPENDED = 0x00000004
    TH32CS_SNAPTHREAD = 0x00000004
    THREAD_SUSPEND_RESUME = 0x0002
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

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

    class _THREADENTRY32(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ThreadID", wintypes.DWORD),
            ("th32OwnerProcessID", wintypes.DWORD),
            ("tpBasePri", wintypes.LONG),
            ("tpDeltaPri", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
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
    _KERNEL32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _KERNEL32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _KERNEL32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(_THREADENTRY32)]
    _KERNEL32.Thread32First.restype = wintypes.BOOL
    _KERNEL32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(_THREADENTRY32)]
    _KERNEL32.Thread32Next.restype = wintypes.BOOL
    _KERNEL32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _KERNEL32.OpenThread.restype = wintypes.HANDLE
    _KERNEL32.ResumeThread.argtypes = [wintypes.HANDLE]
    _KERNEL32.ResumeThread.restype = wintypes.DWORD
    _KERNEL32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _KERNEL32.OpenProcess.restype = wintypes.HANDLE
    _KERNEL32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _KERNEL32.QueryFullProcessImageNameW.restype = wintypes.BOOL


@dataclass(frozen=True)
class CtlContext:
    home_dir: Path
    env_file: Path
    state_dir: Path
    log_dir: Path
    pid_file: Path
    stderr_log: Path
    bind_port: int
    local_health: str


def _build_context(home_arg: str = "") -> CtlContext:
    if home_arg:
        resolved_home = Path(home_arg).expanduser().resolve()
        os.environ["LAGK_HOME"] = str(resolved_home)
        os.environ["LAGK_ENV_FILE"] = str(resolved_home / "gateway.env")
    home_dir = cfg.resolve_home()
    env_file = cfg.resolve_env_file(home_dir)
    state_dir = home_dir / "state"
    log_dir = home_dir / "logs"
    bind_port = cfg.get_bind_port(home_dir)
    return CtlContext(
        home_dir=home_dir,
        env_file=env_file,
        state_dir=state_dir,
        log_dir=log_dir,
        pid_file=state_dir / "task_gateway.pid",
        stderr_log=log_dir / "task_gateway_stderr.log",
        bind_port=bind_port,
        local_health=f"http://127.0.0.1:{bind_port}/health",
    )


def _setup_log(ctx: CtlContext) -> logging.Logger:
    ctx.log_dir.mkdir(parents=True, exist_ok=True)
    lg = logging.getLogger(f"task-gateway-ctl:{ctx.home_dir}")
    lg.setLevel(logging.INFO)
    if not lg.handlers:
        h = RotatingFileHandler(
            ctx.log_dir / "task_gateway_ctl.log",
            maxBytes=2 * 1024 * 1024,
            backupCount=2,
            encoding="utf-8",
        )
        h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        lg.addHandler(h)
    return lg


def _get_windows_user_principal() -> str:
    try:
        proc = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            encoding="utf-8",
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


def _tighten_permissions(path: Path, *, is_dir: bool = False) -> tuple[bool, str]:
    if IS_WIN:
        principal = _get_windows_user_principal()
        if not principal:
            return False, "unable to resolve current Windows user SID"
        grant = f"{principal}:(OI)(CI)(F)" if is_dir else f"{principal}:(F)"
        sys_grant = "*S-1-5-18:(OI)(CI)(F)" if is_dir else "*S-1-5-18:(F)"
        proc = subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", grant, sys_grant],
            capture_output=True,
            text=True,
            encoding="utf-8",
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


def _acquire_singleton(ctx: CtlContext):
    if IS_WIN:
        mutex_name = rf"Local\LAGK-Task-Gateway-{ctx.bind_port}-Singleton"
        h = _KERNEL32.CreateMutexW(None, False, mutex_name)
        if not h:
            return None
        if ctypes.get_last_error() == 183:
            _KERNEL32.CloseHandle(h)
            return None
        return h
    import fcntl

    ctx.state_dir.mkdir(parents=True, exist_ok=True)
    lock_f = (ctx.state_dir / f"task_gateway_{ctx.bind_port}.lock").open("a+", encoding="utf-8")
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


def _is_singleton_held(ctx: CtlContext) -> bool:
    if not IS_WIN and not (ctx.state_dir / f"task_gateway_{ctx.bind_port}.lock").exists():
        return False
    probe = _acquire_singleton(ctx)
    if probe is None:
        return True
    _release_singleton(probe)
    return False


def _create_win_job(lg: logging.Logger):
    if not IS_WIN:
        return None
    h = _KERNEL32.CreateJobObjectW(None, None)
    if not h:
        lg.warning("CreateJobObjectW failed (err=%d); child reaper disabled.", ctypes.get_last_error())
        return None
    info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not _KERNEL32.SetInformationJobObject(h, JOB_OBJECT_EXTENDED_LIMIT_INFO, ctypes.byref(info), ctypes.sizeof(info)):
        err = ctypes.get_last_error()
        lg.warning("SetInformationJobObject failed (err=%d); child reaper disabled.", err)
        _KERNEL32.CloseHandle(h)
        return None
    return h


def _resume_win_process_threads(pid: int) -> int:
    if not IS_WIN:
        return 0
    snap = _KERNEL32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        return 0
    resumed = 0
    try:
        te = _THREADENTRY32()
        te.dwSize = ctypes.sizeof(_THREADENTRY32)
        if _KERNEL32.Thread32First(snap, ctypes.byref(te)):
            while True:
                if te.th32OwnerProcessID == pid:
                    ht = _KERNEL32.OpenThread(THREAD_SUSPEND_RESUME, False, te.th32ThreadID)
                    if ht:
                        try:
                            if _KERNEL32.ResumeThread(ht) != 0xFFFFFFFF:
                                resumed += 1
                        finally:
                            _KERNEL32.CloseHandle(ht)
                if not _KERNEL32.Thread32Next(snap, ctypes.byref(te)):
                    break
    finally:
        _KERNEL32.CloseHandle(snap)
    return resumed


def _http_code(url: str, timeout: float = 2.5) -> int:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "lagk-ctl/1.0"})
        with _LOOPBACK_OPENER.open(req, timeout=timeout) as r:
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


def _rotate_stderr_log(stderr_log: Path) -> None:
    try:
        if stderr_log.is_file() and stderr_log.stat().st_size > STDERR_MAX_BYTES:
            backup = stderr_log.with_name(stderr_log.name + ".1")
            os.replace(stderr_log, backup)
    except OSError:
        pass


def _tail_lines(path: Path, max_lines: int = 5, extra_tokens: tuple[str, ...] = ()) -> list[str]:
    if not path.is_file():
        return []
    try:
        with path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 16384), os.SEEK_SET)
            raw = fh.read().decode("utf-8", errors="replace")
        lines = [ln.rstrip() for ln in raw.splitlines() if ln.strip()]
        return [cfg.redact_secrets(ln, extra_tokens) for ln in lines[-max_lines:]]
    except OSError:
        return []


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if IS_WIN:
        h = _KERNEL32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            return False
        _KERNEL32.CloseHandle(h)
        return True
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _pid_is_task_gateway(pid: int, expected_script: str) -> bool:
    if pid <= 0:
        return False
    if IS_WIN:
        h = _KERNEL32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            return False
        try:
            buf = ctypes.create_unicode_buffer(1024)
            size = wintypes.DWORD(len(buf))
            if not _KERNEL32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                return False
            name = Path(buf.value).name.lower()
            return name in ("python.exe", "pythonw.exe", "py.exe")
        finally:
            _KERNEL32.CloseHandle(h)
    proc_cmdline = Path(f"/proc/{pid}/cmdline")
    if proc_cmdline.is_file():
        try:
            raw = proc_cmdline.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace")
            return expected_script in raw
        except OSError:
            return False
    try:
        p = subprocess.run(
            ["ps", "-p", str(pid), "-o", "command="],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=3,
        )
        return p.returncode == 0 and expected_script in (p.stdout or "")
    except Exception:
        return False


def _terminate_child(proc: subprocess.Popen, lg: logging.Logger) -> None:
    if proc.poll() is not None:
        return
    if IS_WIN:
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            capture_output=True,
            creationflags=CREATE_NO_WINDOW,
        )
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        lg.warning("Child PID=%d did not exit on SIGTERM; sending SIGKILL.", proc.pid)
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass


def _spawn_gateway(ctx: CtlContext, child_env: dict[str, str], h_job, lg: logging.Logger) -> subprocess.Popen:
    _rotate_stderr_log(ctx.stderr_log)
    stderr_fh = ctx.stderr_log.open("ab")
    try:
        kwargs: dict = {
            "cwd": str(ctx.home_dir),
            "env": child_env,
            "stdout": stderr_fh,
            "stderr": stderr_fh,
        }
        use_suspended = bool(IS_WIN and h_job)
        if IS_WIN:
            kwargs["creationflags"] = CREATE_NO_WINDOW | (CREATE_SUSPENDED if use_suspended else 0)
        else:
            kwargs["start_new_session"] = True

        proc = subprocess.Popen([_python_exe(), str(SCRIPT_DIR / "task_gateway.py")], **kwargs)
        if IS_WIN and h_job:
            ok = _KERNEL32.AssignProcessToJobObject(h_job, int(proc._handle))
            if not ok:
                lg.warning("AssignProcessToJobObject failed for PID=%d (err=%d).", proc.pid, ctypes.get_last_error())
            if use_suspended:
                resumed = _resume_win_process_threads(proc.pid)
                if resumed == 0:
                    lg.warning("ResumeThread found 0 threads for suspended PID=%d; respawning without CREATE_SUSPENDED.", proc.pid)
                    proc.kill()
                    proc.wait(timeout=5)
                    kwargs["creationflags"] = CREATE_NO_WINDOW
                    proc = subprocess.Popen([_python_exe(), str(SCRIPT_DIR / "task_gateway.py")], **kwargs)
                    if not _KERNEL32.AssignProcessToJobObject(h_job, int(proc._handle)):
                        lg.warning("AssignProcessToJobObject failed on fallback PID=%d (err=%d).", proc.pid, ctypes.get_last_error())
        return proc
    finally:
        stderr_fh.close()


def run_forever(ctx: CtlContext) -> None:
    ctx.state_dir.mkdir(parents=True, exist_ok=True)
    ctx.log_dir.mkdir(parents=True, exist_ok=True)
    lg = _setup_log(ctx)
    if not ctx.env_file.exists():
        raise FileNotFoundError(f"Missing {ctx.env_file}. Run `python init.py` first.")
    lock = _acquire_singleton(ctx)
    if not lock:
        lg.warning("Another Task-Gateway instance is already running on port %d; exiting.", ctx.bind_port)
        sys.exit(0)

    h_job = _create_win_job(lg)
    failures = 0
    backoff = 2.0
    child_env = os.environ.copy()
    child_env["LAGK_HOME"] = str(ctx.home_dir)
    child_env["LAGK_ENV_FILE"] = str(ctx.env_file)

    token = cfg.get_setting("TASK_GATEWAY_TOKEN", "", home=ctx.home_dir)
    extra_tokens = (token,) if token else ()

    current_proc: subprocess.Popen | None = None
    stopping = False

    def _on_signal(signum: int, _frame) -> None:
        nonlocal stopping
        stopping = True
        lg.info("Received signal %d; shutting down Task-Gateway cleanly.", signum)
        if current_proc is not None and current_proc.poll() is None:
            _terminate_child(current_proc, lg)
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _on_signal)

    try:
        while not stopping:
            t_start = time.monotonic()
            current_proc = _spawn_gateway(ctx, child_env, h_job, lg)
            ctx.pid_file.write_text(
                json.dumps({"supervisor_pid": os.getpid(), "server_pid": current_proc.pid, "port": ctx.bind_port}),
                encoding="utf-8",
            )
            lg.info("Started task_gateway.py PID=%d (port=%d)", current_proc.pid, ctx.bind_port)
            rc = current_proc.wait()
            if stopping:
                break
            alive_for = time.monotonic() - t_start
            if alive_for >= 120.0:
                failures = 0
                backoff = 2.0
            else:
                failures += 1
            lg.warning("task_gateway.py exited rc=%s after %.1fs (failures=%d)", rc, alive_for, failures)
            if alive_for < 10.0 or rc != 0:
                tail = _tail_lines(ctx.stderr_log, max_lines=5, extra_tokens=extra_tokens)
                if tail:
                    lg.error("Last stderr lines from %s:\n  %s", ctx.stderr_log, "\n  ".join(tail))
            if failures >= 5:
                lg.error("Too many rapid crashes; exiting non-zero for service restart.")
                sys.exit(1)
            time.sleep(backoff)
            backoff = min(60.0, backoff * 2)
    except KeyboardInterrupt:
        stopping = True
        lg.info("Interrupted by user (SIGINT); shutting down Task-Gateway.")
    finally:
        if current_proc is not None and current_proc.poll() is None:
            if IS_WIN and h_job:
                _KERNEL32.CloseHandle(h_job)
                h_job = None
                try:
                    current_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    _terminate_child(current_proc, lg)
            else:
                _terminate_child(current_proc, lg)
        ctx.pid_file.unlink(missing_ok=True)
        if h_job:
            _KERNEL32.CloseHandle(h_job)
        _release_singleton(lock)


def stop(ctx: CtlContext) -> None:
    singleton_held = _is_singleton_held(ctx)
    if not ctx.pid_file.exists():
        code = _http_code(ctx.local_health)
        if code == 200:
            print(f"[WARN] No PID file at {ctx.pid_file}, but {ctx.local_health} is still responding (HTTP 200).")
            sys.exit(1)
        print("[STOP] Task-Gateway is not running (no PID file).")
        return

    try:
        data = json.loads(ctx.pid_file.read_text(encoding="utf-8"))
    except Exception:
        data = {}

    sup_pid = int(data.get("supervisor_pid") or 0)
    srv_pid = int(data.get("server_pid") or 0)

    if not singleton_held:
        # Supervisor is not running; never blindly kill potentially reused PIDs.
        if srv_pid > 0 and _pid_is_task_gateway(srv_pid, "task_gateway.py"):
            if IS_WIN:
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(srv_pid)], capture_output=True, creationflags=CREATE_NO_WINDOW)
            else:
                try:
                    if os.getpgid(srv_pid) == srv_pid:
                        os.killpg(srv_pid, signal.SIGTERM)
                    else:
                        os.kill(srv_pid, signal.SIGTERM)
                except OSError:
                    pass
        ctx.pid_file.unlink(missing_ok=True)
        print("[STOP] Cleaned stale PID file (supervisor was not running).")
        return

    # Terminate supervisor FIRST so it stops respawning and reaps its child cleanly.
    if sup_pid > 0 and sup_pid != os.getpid() and _pid_is_task_gateway(sup_pid, "task_gateway_ctl.py"):
        if IS_WIN:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(sup_pid)], capture_output=True, creationflags=CREATE_NO_WINDOW)
        else:
            # NEVER call os.killpg on supervisor_pid (it shares the caller's shell/CI process group).
            try:
                os.kill(sup_pid, signal.SIGTERM)
            except OSError:
                pass
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and _pid_alive(sup_pid):
            time.sleep(0.15)

    # Fallback: terminate verified server_pid if still alive.
    if srv_pid > 0 and srv_pid != os.getpid() and _pid_alive(srv_pid) and _pid_is_task_gateway(srv_pid, "task_gateway.py"):
        if IS_WIN:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(srv_pid)], capture_output=True, creationflags=CREATE_NO_WINDOW)
        else:
            try:
                if os.getpgid(srv_pid) == srv_pid:
                    os.killpg(srv_pid, signal.SIGTERM)
                else:
                    os.kill(srv_pid, signal.SIGTERM)
            except OSError:
                pass
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and _pid_alive(srv_pid):
                time.sleep(0.15)
            if _pid_alive(srv_pid):
                try:
                    if os.getpgid(srv_pid) == srv_pid:
                        os.killpg(srv_pid, signal.SIGKILL)
                    else:
                        os.kill(srv_pid, signal.SIGKILL)
                except OSError:
                    pass

    ctx.pid_file.unlink(missing_ok=True)
    print("[STOP] Task-Gateway stopped.")


def restart(ctx: CtlContext) -> None:
    """Stop any running supervisor/gateway and launch a fresh detached supervisor."""
    stop(ctx)
    cmd = [sys.executable, str(Path(__file__).resolve()), "run", "--home", str(ctx.home_dir)]
    kwargs: dict[str, object] = {
        "cwd": str(ctx.home_dir),
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if IS_WIN:
        kwargs["creationflags"] = CREATE_NO_WINDOW | getattr(subprocess, "DETACHED_PROCESS", 0)
    else:
        kwargs["start_new_session"] = True
    subprocess.Popen(cmd, **kwargs)
    deadline = time.monotonic() + 12.0
    while time.monotonic() < deadline:
        if _http_code(ctx.local_health) == 200:
            print(f"[RESTART] Task-Gateway is healthy ({ctx.local_health}).")
            return
        time.sleep(0.3)
    print(f"[WARN] Task-Gateway restarted but {ctx.local_health} did not return 200 within 12s; check {ctx.stderr_log}.", file=sys.stderr)
    sys.exit(1)


def status(ctx: CtlContext) -> None:
    pid_info = {}
    if ctx.pid_file.exists():
        try:
            pid_info = json.loads(ctx.pid_file.read_text(encoding="utf-8"))
        except Exception:
            pass
    code = _http_code(ctx.local_health)
    print(f"home          : {ctx.home_dir}")
    print(f"env_file      : {ctx.env_file}")
    print(f"pid_info      : {pid_info or 'NONE'}")
    print(f"local /health : {code} ({ctx.local_health})")
    print(f"stderr_log    : {ctx.stderr_log}")
    if code != 200 and ctx.stderr_log.is_file():
        tok = cfg.get_setting("TASK_GATEWAY_TOKEN", "", home=ctx.home_dir)
        tail = _tail_lines(ctx.stderr_log, max_lines=5, extra_tokens=(tok,) if tok else ())
        if tail:
            print("recent_stderr :")
            for ln in tail:
                print(f"  {ln}")


def rotate_token(ctx: CtlContext) -> None:
    if not ctx.env_file.exists():
        raise FileNotFoundError(f"Missing {ctx.env_file}. Run `python init.py` first.")
    new_tok = secrets.token_hex(32)
    lines = ctx.env_file.read_text(encoding="utf-8-sig").splitlines()
    replaced = False
    out: list[str] = []
    for ln in lines:
        stripped = ln.strip()
        bare = stripped[7:].strip() if stripped.startswith("export ") else stripped
        if bare.startswith("TASK_GATEWAY_TOKEN="):
            if not replaced:
                out.append(f"TASK_GATEWAY_TOKEN={new_tok}")
                replaced = True
            # Drop any duplicate TASK_GATEWAY_TOKEN lines so an older entry can never override the new token.
        else:
            out.append(ln)
    if not replaced:
        out.insert(0, f"TASK_GATEWAY_TOKEN={new_tok}")

    payload = ("\n".join(out) + "\n").encode("utf-8")
    tmp = ctx.env_file.with_name(f".{ctx.env_file.name}.{secrets.token_hex(6)}.tmp")
    try:
        if IS_WIN:
            with tmp.open("wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            ok_acl, acl_err = _tighten_permissions(tmp)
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
            ok_acl, acl_err = _tighten_permissions(tmp)
        os.replace(tmp, ctx.env_file)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise

    if not ok_acl:
        print(f"[WARN] Could not tighten permissions on {ctx.env_file}: {acl_err}", file=sys.stderr)
    print(f"Rotated TASK_GATEWAY_TOKEN in {ctx.env_file} (secret hidden). Restart Task-Gateway to apply.")


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="task_gateway_ctl.py",
        description="Cross-platform supervisor for Task-Gateway",
    )
    parser.add_argument(
        "cmd",
        nargs="?",
        default="status",
        choices=("run", "status", "stop", "restart", "rotate-token"),
        help="Supervisor action (default: status)",
    )
    parser.add_argument(
        "--home",
        default="",
        help="Isolated control-plane home directory (overrides LAGK_HOME and LAGK_ENV_FILE)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = _parse_args(argv)
    ctx = _build_context(args.home)
    if args.cmd == "run":
        run_forever(ctx)
    elif args.cmd == "stop":
        stop(ctx)
    elif args.cmd == "restart":
        restart(ctx)
    elif args.cmd == "status":
        status(ctx)
    elif args.cmd == "rotate-token":
        rotate_token(ctx)


if __name__ == "__main__":
    main()
