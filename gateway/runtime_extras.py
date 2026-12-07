#!/usr/bin/env python3
"""
Standalone zero-dependency runtime extras for GemBridge:

- `CheckpointStore`: silent pre-mutation file/directory ring-buffer snapshots with unified diff
  and atomic 1-click rollback (`STATE_DIR/checkpoints/<cp_id>/`).
- `PersistentProcessManager`: long-lived interactive/dev-server subprocess pool separate from
  async `/jobs`, with stdin writing, Ctrl+C signaling, readiness polling (`ready_pattern` /
  `wait_port`), monotonic cursor output streaming, secret redaction, and process-tree cleanup.
"""

from __future__ import annotations

import codecs
import difflib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import threading
import time
from typing import Any, Callable

_SAFE_CP_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_IO_REPARSE_TAG_SYMLINK = 0xA000000C
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)


def _is_link_or_junction(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
    except OSError:
        pass
    is_junc = getattr(path, "is_junction", None)
    if callable(is_junc):
        try:
            if is_junc():
                return True
        except OSError:
            pass
    if os.name == "nt":
        try:
            st = os.lstat(path)
            tag = getattr(st, "st_reparse_tag", 0)
            if tag in (_IO_REPARSE_TAG_SYMLINK, _IO_REPARSE_TAG_MOUNT_POINT):
                return True
        except OSError:
            pass
    return False


def _atomic_write_bytes(path: Path, data: bytes, *, private_posix: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(5)}.tmp")
    try:
        if private_posix and os.name != "nt":
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                fh = os.fdopen(fd, "wb")
                fd = -1
                with fh:
                    fh.write(data)
                    fh.flush()
            finally:
                if fd >= 0:
                    os.close(fd)
        else:
            with tmp.open("wb") as fh:
                fh.write(data)
                fh.flush()
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _decode_text_or_binary(raw: bytes) -> tuple[bool, str]:
    if b"\x00" in raw[:8192]:
        return True, ""
    try:
        return False, raw.decode("utf-8")
    except UnicodeDecodeError:
        return False, raw.decode("utf-8", errors="replace")


class CheckpointStore:
    """
    Bounded ring-buffer store for silent pre-mutation file snapshots and 1-click rollback.

    Layout: `<state_dir>/checkpoints/<cp_id>/{meta.json, files/0000.bin, ...}`.
    """

    def __init__(
        self,
        state_dir: Path,
        *,
        max_entries: int = 50,
        max_total_bytes: int = 50 * 1024 * 1024,
        redact_fn: Callable[[str], str] | None = None,
        path_validator: Callable[[Path], bool] | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.root_dir = self.state_dir / "checkpoints"
        self.max_entries = max(1, int(max_entries))
        self.max_total_bytes = max(64 * 1024, int(max_total_bytes))
        self._redact_fn = redact_fn
        self._path_validator = path_validator
        self._lock = threading.Lock()
        self.root_dir.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            try:
                os.chmod(self.root_dir, 0o700)
            except OSError:
                pass

    def _cp_dir(self, cp_id: str) -> Path:
        if not isinstance(cp_id, str) or not _SAFE_CP_ID_RE.fullmatch(cp_id):
            raise ValueError(f"Invalid checkpoint id: {cp_id!r}")
        return self.root_dir / cp_id

    def _read_meta(self, cp_dir: Path) -> dict[str, Any] | None:
        meta_path = cp_dir / "meta.json"
        if not meta_path.is_file():
            return None
        try:
            data = json.loads(meta_path.read_text(encoding="utf-8", errors="replace"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def _summarize(self, meta: dict[str, Any]) -> dict[str, Any]:
        files = meta.get("files") if isinstance(meta.get("files"), list) else []
        display_paths = meta.get("display_paths")
        if not isinstance(display_paths, list):
            display_paths = [str(f.get("display_path", "")) for f in files if isinstance(f, dict)]
        out: dict[str, Any] = {
            "id": str(meta.get("id", "")),
            "action": str(meta.get("action", "")),
            "created_at": float(meta.get("created_at", 0.0) or 0.0),
            "total_bytes": int(meta.get("total_bytes", 0) or 0),
            "file_count": len(files),
            "files": display_paths[:20],
            "truncated": bool(meta.get("truncated", False)),
        }
        if meta.get("restored_at"):
            out["restored_at"] = float(meta["restored_at"])
        return out

    def _prune_locked(self, keep_id: str = "") -> None:
        if not self.root_dir.is_dir():
            return
        records: list[tuple[float, str, int, Path]] = []
        for child in self.root_dir.iterdir():
            if not child.is_dir():
                continue
            meta = self._read_meta(child)
            if meta is None:
                shutil.rmtree(child, ignore_errors=True)
                continue
            created_at = float(meta.get("created_at", 0.0) or 0.0)
            size = int(meta.get("total_bytes", 0) or 0)
            records.append((created_at, child.name, size, child))

        # Sort oldest first so we evict oldest beyond max_entries or max_total_bytes
        records.sort(key=lambda r: (r[0], r[1]))
        total_bytes = sum(r[2] for r in records)
        remaining = list(records)

        idx = 0
        while idx < len(remaining) and (len(remaining) > self.max_entries or total_bytes > self.max_total_bytes):
            _, cid, sz, path = remaining[idx]
            if cid == keep_id and len(remaining) <= self.max_entries:
                idx += 1
                continue
            if cid == keep_id and len(remaining) == 1:
                break
            shutil.rmtree(path, ignore_errors=True)
            total_bytes -= sz
            remaining.pop(idx)

    def create_checkpoint(
        self,
        action: str,
        targets: list[tuple[Path, str]],
        *,
        redact_fn: Callable[[str], str] | None = None,
    ) -> dict[str, Any] | None:
        """Snapshot existing regular files/dirs (or mark non-existent paths as 'created')."""
        if not targets:
            return None

        eff_redact = redact_fn or self._redact_fn
        created_at = time.time()
        cp_id = f"cp_{int(created_at)}_{secrets.token_hex(4)}"
        cp_dir = self.root_dir / cp_id
        files_dir = cp_dir / "files"

        max_files_per_cp = 500
        budget_remaining = self.max_total_bytes
        entries: list[dict[str, Any]] = []
        seen_paths: set[str] = set()
        total_bytes = 0
        any_truncated = False
        file_idx = 0

        with self._lock:
            cp_dir.mkdir(parents=True, exist_ok=True)
            if os.name != "nt":
                try:
                    os.chmod(cp_dir, 0o700)
                except OSError:
                    pass

            def _snapshot_regular_file(abs_p: Path, disp: str, kind: str) -> None:
                nonlocal budget_remaining, total_bytes, any_truncated, file_idx
                norm = os.path.normcase(str(abs_p))
                if norm in seen_paths:
                    return
                seen_paths.add(norm)
                if len(entries) >= max_files_per_cp:
                    any_truncated = True
                    return
                try:
                    st = os.lstat(abs_p)
                    size = int(st.st_size)
                except OSError:
                    return
                if size > budget_remaining:
                    any_truncated = True
                    entries.append(
                        {
                            "abs_path": str(abs_p),
                            "display_path": disp,
                            "kind": kind,
                            "backup_rel": "",
                            "size": size,
                            "truncated": True,
                        }
                    )
                    return
                try:
                    raw = abs_p.read_bytes()
                except OSError:
                    return
                if len(raw) > budget_remaining:
                    any_truncated = True
                    entries.append(
                        {
                            "abs_path": str(abs_p),
                            "display_path": disp,
                            "kind": kind,
                            "backup_rel": "",
                            "size": len(raw),
                            "truncated": True,
                        }
                    )
                    return
                files_dir.mkdir(parents=True, exist_ok=True)
                rel_name = f"files/{file_idx:04d}.bin"
                file_idx += 1
                _atomic_write_bytes(cp_dir / rel_name, raw, private_posix=True)
                budget_remaining -= len(raw)
                total_bytes += len(raw)
                entries.append(
                    {
                        "abs_path": str(abs_p),
                        "display_path": disp,
                        "kind": kind,
                        "backup_rel": rel_name,
                        "size": len(raw),
                        "truncated": False,
                    }
                )

            try:
                for item in targets:
                    if isinstance(item, tuple):
                        raw_p, disp_raw = item
                        abs_p = Path(raw_p)
                        disp = str(disp_raw or abs_p.name)
                    else:
                        abs_p = Path(item)
                        disp = abs_p.name
                    if eff_redact is not None:
                        disp = eff_redact(disp)

                    if _is_link_or_junction(abs_p):
                        continue

                    if not abs_p.exists():
                        norm = os.path.normcase(str(abs_p))
                        if norm not in seen_paths:
                            seen_paths.add(norm)
                            entries.append(
                                {
                                    "abs_path": str(abs_p),
                                    "display_path": disp,
                                    "kind": "created",
                                    "backup_rel": "",
                                    "size": 0,
                                    "truncated": False,
                                }
                            )
                    elif abs_p.is_file():
                        _snapshot_regular_file(abs_p, disp, "modified")
                    elif abs_p.is_dir():
                        snap_count_before = len(entries)
                        for root_s, dirnames, filenames in os.walk(abs_p, followlinks=False):
                            root_p = Path(root_s)
                            # Prune symlinked/junction subdirectories
                            kept_dirs: list[str] = []
                            for dname in sorted(dirnames):
                                if not _is_link_or_junction(root_p / dname):
                                    kept_dirs.append(dname)
                            dirnames[:] = kept_dirs
                            for fname in sorted(filenames):
                                fp = root_p / fname
                                if _is_link_or_junction(fp):
                                    continue
                                try:
                                    rel = fp.relative_to(abs_p).as_posix()
                                except ValueError:
                                    continue
                                f_disp = f"{disp.rstrip('/')}/{rel}" if disp else rel
                                if eff_redact is not None:
                                    f_disp = eff_redact(f_disp)
                                _snapshot_regular_file(fp, f_disp, "deleted_dir_file")
                                if len(entries) >= max_files_per_cp:
                                    any_truncated = True
                                    break
                            if len(entries) >= max_files_per_cp:
                                break
                        if len(entries) == snap_count_before:
                            norm = os.path.normcase(str(abs_p))
                            if norm not in seen_paths:
                                seen_paths.add(norm)
                                entries.append(
                                    {
                                        "abs_path": str(abs_p),
                                        "display_path": disp,
                                        "kind": "deleted_dir",
                                        "backup_rel": "",
                                        "size": 0,
                                        "truncated": False,
                                    }
                                )

                if not entries:
                    shutil.rmtree(cp_dir, ignore_errors=True)
                    return None

                safe_action = eff_redact(str(action)) if eff_redact is not None else str(action)
                meta: dict[str, Any] = {
                    "id": cp_id,
                    "action": safe_action,
                    "created_at": created_at,
                    "total_bytes": total_bytes,
                    "truncated": any_truncated,
                    "files": entries,
                    "display_paths": [e["display_path"] for e in entries[:50]],
                }
                _atomic_write_bytes(
                    cp_dir / "meta.json",
                    json.dumps(meta, ensure_ascii=False, indent=2).encode("utf-8"),
                    private_posix=True,
                )
                self._prune_locked(keep_id=cp_id)
                return self._summarize(meta)
            except Exception:
                shutil.rmtree(cp_dir, ignore_errors=True)
                raise

    def list_checkpoints(self, limit: int = 30) -> list[dict[str, Any]]:
        """List newest checkpoints first (summary metadata only)."""
        cap = max(1, min(200, int(limit)))
        with self._lock:
            if not self.root_dir.is_dir():
                return []
            metas: list[dict[str, Any]] = []
            for child in self.root_dir.iterdir():
                if not child.is_dir():
                    continue
                meta = self._read_meta(child)
                if meta is not None:
                    metas.append(meta)
            metas.sort(key=lambda m: (float(m.get("created_at", 0.0) or 0.0), str(m.get("id", ""))), reverse=True)
            return [self._summarize(m) for m in metas[:cap]]

    def diff_checkpoint(
        self,
        cp_id: str,
        *,
        redact_fn: Callable[[str], str] | None = None,
    ) -> dict[str, Any]:
        """Compute redacted unified diffs comparing a checkpoint snapshot against current disk state."""
        eff_redact = redact_fn or self._redact_fn or (lambda s: s)
        with self._lock:
            cp_dir = self._cp_dir(cp_id)
            meta = self._read_meta(cp_dir)
            if meta is None:
                raise FileNotFoundError(f"Checkpoint not found: {cp_id}")
            entries = meta.get("files") if isinstance(meta.get("files"), list) else []

            diffs: list[dict[str, Any]] = []
            total_diff_chars = 0
            max_total_diff_chars = 128 * 1024
            max_per_file_chars = 32 * 1024

            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                disp = str(entry.get("display_path", ""))
                kind = str(entry.get("kind", "modified"))
                abs_p = Path(str(entry.get("abs_path", "")))
                backup_rel = str(entry.get("backup_rel", ""))

                if kind == "deleted_dir":
                    exists_now = abs_p.is_dir() and not _is_link_or_junction(abs_p)
                    diffs.append(
                        {
                            "path": eff_redact(disp),
                            "kind": kind,
                            "status": "unchanged" if exists_now else "deleted_dir",
                            "diff": "" if exists_now else f"--- a/{eff_redact(disp)}/ (directory)\n+++ /dev/null",
                        }
                    )
                    continue

                if entry.get("truncated"):
                    diffs.append(
                        {
                            "path": eff_redact(disp),
                            "kind": kind,
                            "status": "truncated",
                            "diff": "[snapshot skipped: exceeded checkpoint size budget]",
                        }
                    )
                    continue

                before_raw = b""
                if backup_rel:
                    bf = cp_dir / backup_rel
                    if bf.is_file():
                        before_raw = bf.read_bytes()

                after_exists = abs_p.is_file() and not _is_link_or_junction(abs_p)
                after_raw = b""
                if after_exists:
                    try:
                        if abs_p.stat().st_size <= 2 * 1024 * 1024:
                            after_raw = abs_p.read_bytes()
                        else:
                            diffs.append(
                                {
                                    "path": eff_redact(disp),
                                    "kind": kind,
                                    "status": "too_large",
                                    "diff": "[current file >2 MiB; diff omitted]",
                                }
                            )
                            continue
                    except OSError:
                        after_exists = False

                if kind == "created" and not after_exists:
                    diffs.append({"path": eff_redact(disp), "kind": kind, "status": "already_removed", "diff": ""})
                    continue

                before_bin, before_txt = _decode_text_or_binary(before_raw)
                after_bin, after_txt = _decode_text_or_binary(after_raw)
                if before_bin or after_bin:
                    status = "unchanged" if before_raw == after_raw else "binary_changed"
                    diffs.append(
                        {
                            "path": eff_redact(disp),
                            "kind": kind,
                            "status": status,
                            "diff": "" if status == "unchanged" else f"[binary file changed: {len(before_raw)}B -> {len(after_raw)}B]",
                        }
                    )
                    continue

                if before_txt == after_txt and (kind != "created" or not after_exists):
                    diffs.append({"path": eff_redact(disp), "kind": kind, "status": "unchanged", "diff": ""})
                    continue

                before_lines = before_txt.splitlines() if before_raw else []
                after_lines = after_txt.splitlines() if after_exists else []
                from_lbl = "/dev/null" if kind == "created" else f"a/{disp}"
                to_lbl = "/dev/null" if not after_exists else f"b/{disp}"
                udiff = "\n".join(difflib.unified_diff(before_lines, after_lines, fromfile=from_lbl, tofile=to_lbl, lineterm=""))
                udiff = eff_redact(udiff)
                if len(udiff) > max_per_file_chars:
                    udiff = udiff[: max_per_file_chars - 24] + "\n... [diff truncated]"
                if total_diff_chars + len(udiff) > max_total_diff_chars:
                    rem = max(0, max_total_diff_chars - total_diff_chars)
                    udiff = (udiff[:rem] + "\n... [total diff truncated]") if rem > 0 else "[total diff budget exceeded]"
                total_diff_chars += len(udiff)
                status = "created" if kind == "created" else ("deleted" if not after_exists else "modified")
                diffs.append({"path": eff_redact(disp), "kind": kind, "status": status, "diff": udiff})

            return {
                "ok": True,
                "id": cp_id,
                "action": eff_redact(str(meta.get("action", ""))),
                "created_at": float(meta.get("created_at", 0.0) or 0.0),
                "diffs": diffs,
            }

    def restore_checkpoint(
        self,
        cp_id: str,
        *,
        path_validator: Callable[[Path], bool] | None = None,
    ) -> dict[str, Any]:
        """
        Atomically restore backed-up files and remove files created by the checkpointed action.
        Validates every target path with path_validator (and rejects symlinks/junctions) before writing.
        """
        validator = path_validator or self._path_validator
        with self._lock:
            cp_dir = self._cp_dir(cp_id)
            meta = self._read_meta(cp_dir)
            if meta is None:
                raise FileNotFoundError(f"Checkpoint not found: {cp_id}")
            entries = meta.get("files") if isinstance(meta.get("files"), list) else []

            # Pass 1: validate every path before mutating disk
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                target_p = Path(str(entry.get("abs_path", "")))
                disp = str(entry.get("display_path", target_p.name))
                if _is_link_or_junction(target_p) or (target_p.parent.exists() and _is_link_or_junction(target_p.parent)):
                    raise PermissionError(f"Refusing to restore symlink/junction path: {disp}")
                if validator is not None and not validator(target_p):
                    raise PermissionError(f"Restore target outside allowed workspace roots: {disp}")

            restored: list[str] = []
            removed: list[str] = []
            skipped: list[str] = []

            # Pass 2: execute restore
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                target_p = Path(str(entry.get("abs_path", "")))
                disp = str(entry.get("display_path", target_p.name))
                kind = str(entry.get("kind", "modified"))
                backup_rel = str(entry.get("backup_rel", ""))

                if kind == "created":
                    if target_p.exists() and not _is_link_or_junction(target_p):
                        if target_p.is_file():
                            target_p.unlink()
                            removed.append(disp)
                        else:
                            skipped.append(disp)
                    continue

                if kind == "deleted_dir":
                    target_p.mkdir(parents=True, exist_ok=True)
                    restored.append(disp)
                    continue

                if entry.get("truncated") or not backup_rel:
                    skipped.append(disp)
                    continue
                backup_file = cp_dir / backup_rel
                if not backup_file.is_file():
                    skipped.append(disp)
                    continue
                raw = backup_file.read_bytes()
                _atomic_write_bytes(target_p, raw, private_posix=False)
                restored.append(disp)

            meta["restored_at"] = time.time()
            _atomic_write_bytes(
                cp_dir / "meta.json",
                json.dumps(meta, ensure_ascii=False, indent=2).encode("utf-8"),
                private_posix=True,
            )
            return {
                "ok": True,
                "id": cp_id,
                "action": str(meta.get("action", "")),
                "restored": restored,
                "removed": removed,
                "skipped": skipped,
            }


class _ManagedProcess:
    def __init__(
        self,
        *,
        proc_id: str,
        label: str,
        command_preview: str,
        display_cwd: str,
        proc: subprocess.Popen[bytes],
        max_buf_bytes: int,
    ) -> None:
        self.proc_id = proc_id
        self.label = label
        self.command_preview = command_preview
        self.display_cwd = display_cwd
        self.proc = proc
        self.pid = int(proc.pid)
        self.max_buf_bytes = max_buf_bytes
        self.started_at = time.time()
        self.finished_at: float | None = None
        self.status = "running"
        self.exit_code: int | None = None

        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.stdin_lock = threading.Lock()
        self.buf = ""
        self.base_offset = 0
        self.active_readers = 2

    def append_output_locked(self, chunk: str) -> None:
        if not chunk:
            return
        self.buf += chunk
        if len(self.buf) > self.max_buf_bytes:
            drop = len(self.buf) - self.max_buf_bytes
            self.buf = self.buf[drop:]
            self.base_offset += drop
        self.cond.notify_all()

    def refresh_status_locked(self) -> None:
        if self.status != "running":
            return
        rc = self.proc.poll()
        if rc is not None:
            self.exit_code = int(rc)
            self.status = "exited"
            self.finished_at = self.finished_at or time.time()
            self.cond.notify_all()


class PersistentProcessManager:
    """
    Bounded pool of detached long-lived/interactive subprocesses with incremental cursor reads,
    stdin input, Ctrl+C signaling, optional readiness waiting, and clean process-tree shutdown.
    """

    def __init__(
        self,
        *,
        max_procs: int = 5,
        max_buf_bytes: int = 256 * 1024,
        kill_tree_fn: Callable[[int], None],
        env_fn: Callable[[], dict[str, str]],
        redact_fn: Callable[[str], str],
        clean_fn: Callable[[str], str],
    ) -> None:
        self.max_procs = max(1, int(max_procs))
        self.max_buf_bytes = max(8 * 1024, int(max_buf_bytes))
        self._kill_tree_fn = kill_tree_fn
        self._env_fn = env_fn
        self._redact_fn = redact_fn
        self._clean_fn = clean_fn
        self._lock = threading.Lock()
        self._procs: dict[str, _ManagedProcess] = {}

    def _prune_finished_locked(self, max_finished: int = 10) -> None:
        finished: list[tuple[float, str]] = []
        for pid_key, mp in self._procs.items():
            with mp.lock:
                mp.refresh_status_locked()
                if mp.status != "running":
                    finished.append((mp.finished_at or mp.started_at, pid_key))
        if len(finished) <= max_finished:
            return
        finished.sort(key=lambda item: item[0])
        for _, pid_key in finished[: len(finished) - max_finished]:
            self._procs.pop(pid_key, None)

    def _reader_worker(self, mp: _ManagedProcess, stream: Any) -> None:
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        read_fn = getattr(stream, "read1", None) or stream.read
        try:
            while True:
                data = read_fn(4096)
                if not data:
                    break
                decoded = decoder.decode(data, final=False)
                if decoded:
                    cleaned = self._redact_fn(self._clean_fn(decoded))
                    if cleaned:
                        with mp.lock:
                            mp.append_output_locked(cleaned)
            tail = decoder.decode(b"", final=True)
            if tail:
                cleaned = self._redact_fn(self._clean_fn(tail))
                if cleaned:
                    with mp.lock:
                        mp.append_output_locked(cleaned)
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass
            with mp.lock:
                mp.active_readers -= 1
                if mp.active_readers <= 0:
                    if mp.proc.poll() is None:
                        try:
                            mp.proc.wait(timeout=0.5)
                        except Exception:
                            pass
                    mp.refresh_status_locked()
                    mp.cond.notify_all()

    @staticmethod
    def _probe_loopback_port(port: int) -> bool:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            return False

    def start(
        self,
        command_argv: list[str],
        cwd: Path,
        display_cwd: str,
        *,
        label: str = "",
        ready_pattern: str = "",
        wait_port: int = 0,
        wait_timeout_sec: float = 0.0,
    ) -> dict[str, Any]:
        """Spawn a detached process with piped stdin/stdout/stderr and optional readiness wait."""
        if not command_argv:
            raise ValueError("command_argv must not be empty")

        ready_re: re.Pattern[str] | None = None
        if ready_pattern:
            try:
                ready_re = re.compile(ready_pattern)
            except re.error as exc:
                raise ValueError(f"Invalid ready_pattern regex: {exc}") from exc

        port_int = int(wait_port or 0)
        if port_int != 0 and not (1024 <= port_int <= 65535):
            raise ValueError("wait_port must be 0 or between 1024 and 65535")

        eff_wait = max(0.0, min(15.0, float(wait_timeout_sec or 0.0)))
        if (ready_re is not None or port_int > 0) and eff_wait <= 0.0:
            eff_wait = 5.0

        with self._lock:
            self._prune_finished_locked()
            running = 0
            for existing in self._procs.values():
                with existing.lock:
                    existing.refresh_status_locked()
                    if existing.status == "running":
                        running += 1
            if running >= self.max_procs:
                raise RuntimeError(
                    f"Maximum concurrent persistent processes ({self.max_procs}) reached; stop an existing process first."
                )

            proc_id = f"proc_{secrets.token_hex(6)}"
            kwargs: dict[str, Any] = {
                "cwd": str(cwd),
                "stdin": subprocess.PIPE,
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "bufsize": 0,
                "env": self._env_fn(),
            }
            if os.name == "nt":
                kwargs["creationflags"] = _CREATE_NO_WINDOW | _CREATE_NEW_PROCESS_GROUP
            else:
                kwargs["start_new_session"] = True

            proc = subprocess.Popen(command_argv, **kwargs)
            cmd_preview = self._redact_fn(" ".join(str(a) for a in command_argv))[:300]
            safe_label = self._redact_fn(str(label or "").strip())[:80]
            mp = _ManagedProcess(
                proc_id=proc_id,
                label=safe_label,
                command_preview=cmd_preview,
                display_cwd=display_cwd,
                proc=proc,
                max_buf_bytes=self.max_buf_bytes,
            )
            self._procs[proc_id] = mp

        t_out = threading.Thread(target=self._reader_worker, args=(mp, proc.stdout), daemon=True, name=f"proc-out-{proc_id}")
        t_err = threading.Thread(target=self._reader_worker, args=(mp, proc.stderr), daemon=True, name=f"proc-err-{proc_id}")
        t_out.start()
        t_err.start()

        ready = ready_re is None and port_int == 0
        if eff_wait > 0.0 and (ready_re is not None or port_int > 0):
            deadline = time.monotonic() + eff_wait
            while True:
                with mp.lock:
                    mp.refresh_status_locked()
                    pat_ok = True if ready_re is None else bool(ready_re.search(mp.buf))
                    exited = mp.status != "running"
                port_ok = True if port_int == 0 else self._probe_loopback_port(port_int)
                if pat_ok and port_ok:
                    ready = True
                    break
                if exited:
                    ready = pat_ok and port_ok
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    break
                with mp.lock:
                    mp.cond.wait(timeout=min(0.15, remaining))

        with mp.lock:
            mp.refresh_status_locked()
            raw_slice = mp.buf[:16000]
            initial_out = self._redact_fn(raw_slice)
            next_cursor = mp.base_offset + len(raw_slice)
            return {
                "ok": True,
                "proc_id": mp.proc_id,
                "label": mp.label,
                "pid": mp.pid,
                "cwd": mp.display_cwd,
                "command": mp.command_preview,
                "status": mp.status,
                "exit_code": mp.exit_code,
                "ready": ready,
                "started_at": mp.started_at,
                "output": initial_out,
                "next_cursor": next_cursor,
            }

    def _get_proc(self, proc_id: str) -> _ManagedProcess:
        with self._lock:
            mp = self._procs.get(proc_id)
        if mp is None:
            raise KeyError(f"Unknown process id: {proc_id}")
        return mp

    def read(self, proc_id: str, *, cursor: int = 0, max_chars: int = 16000) -> dict[str, Any]:
        """Return incremental output starting at monotonic character offset `cursor`."""
        mp = self._get_proc(proc_id)
        cur = max(0, int(cursor))
        limit = max(1, min(64000, int(max_chars)))
        with mp.lock:
            mp.refresh_status_locked()
            eff_start = max(cur, mp.base_offset)
            dropped = max(0, mp.base_offset - cur)
            local_start = eff_start - mp.base_offset
            chunk = mp.buf[local_start : local_start + limit]
            next_cursor = eff_start + len(chunk)
            has_more = next_cursor < (mp.base_offset + len(mp.buf))
            return {
                "ok": True,
                "proc_id": mp.proc_id,
                "label": mp.label,
                "pid": mp.pid,
                "cwd": mp.display_cwd,
                "status": mp.status,
                "exit_code": mp.exit_code,
                "output": self._redact_fn(chunk),
                "cursor": eff_start,
                "next_cursor": next_cursor,
                "has_more": has_more,
                "dropped_chars": dropped,
            }

    def write(self, proc_id: str, data: str = "", *, send_ctrl_c: bool = False) -> dict[str, Any]:
        """Write UTF-8 data to process stdin and/or send Ctrl+C / SIGINT to the process group."""
        mp = self._get_proc(proc_id)
        with mp.lock:
            mp.refresh_status_locked()
            if mp.status != "running":
                raise RuntimeError(f"Process {proc_id} is not running (status={mp.status})")

        bytes_written = 0
        ctrl_c_sent = False
        with mp.stdin_lock:
            if send_ctrl_c:
                if os.name == "nt":
                    # On Windows, CTRL_BREAK_EVENT targets only the child's CREATE_NEW_PROCESS_GROUP
                    # without interrupting the parent gateway console.
                    try:
                        os.kill(mp.pid, signal.CTRL_BREAK_EVENT)
                        ctrl_c_sent = True
                    except OSError:
                        if mp.proc.stdin is not None and not mp.proc.stdin.closed:
                            try:
                                mp.proc.stdin.write(b"\x03")
                                mp.proc.stdin.flush()
                                ctrl_c_sent = True
                            except OSError:
                                pass
                else:
                    try:
                        os.killpg(os.getpgid(mp.pid), signal.SIGINT)
                        ctrl_c_sent = True
                    except OSError:
                        try:
                            os.kill(mp.pid, signal.SIGINT)
                            ctrl_c_sent = True
                        except OSError:
                            pass

            if data:
                if mp.proc.stdin is None or mp.proc.stdin.closed:
                    raise RuntimeError(f"Process {proc_id} stdin is closed")
                payload = data.encode("utf-8")
                mp.proc.stdin.write(payload)
                mp.proc.stdin.flush()
                bytes_written = len(payload)

        with mp.lock:
            mp.refresh_status_locked()
            return {
                "ok": True,
                "proc_id": mp.proc_id,
                "pid": mp.pid,
                "status": mp.status,
                "bytes_written": bytes_written,
                "sent_ctrl_c": ctrl_c_sent,
            }

    def list_procs(self) -> list[dict[str, Any]]:
        """List active and recent finished processes (pruning finished > 10) with last 800-char tail."""
        with self._lock:
            self._prune_finished_locked(max_finished=10)
            procs = list(self._procs.values())

        items: list[dict[str, Any]] = []
        for mp in procs:
            with mp.lock:
                mp.refresh_status_locked()
                items.append(
                    {
                        "proc_id": mp.proc_id,
                        "label": mp.label,
                        "pid": mp.pid,
                        "cwd": mp.display_cwd,
                        "command": mp.command_preview,
                        "status": mp.status,
                        "exit_code": mp.exit_code,
                        "started_at": mp.started_at,
                        "finished_at": mp.finished_at,
                        "tail": self._redact_fn(mp.buf[-800:]),
                        "next_cursor": mp.base_offset + len(mp.buf),
                    }
                )
        items.sort(key=lambda r: (0 if r["status"] == "running" else 1, -float(r["started_at"])))
        return items

    def stop(self, proc_id: str) -> dict[str, Any]:
        """Close stdin and terminate the entire process tree for `proc_id`."""
        mp = self._get_proc(proc_id)
        with mp.stdin_lock:
            if mp.proc.stdin is not None and not mp.proc.stdin.closed:
                try:
                    mp.proc.stdin.close()
                except Exception:
                    pass
        if mp.proc.poll() is None:
            try:
                self._kill_tree_fn(mp.pid)
            except Exception:
                try:
                    mp.proc.kill()
                except Exception:
                    pass
            try:
                mp.proc.wait(timeout=2.0)
            except Exception:
                pass
        with mp.lock:
            rc = mp.proc.poll()
            mp.exit_code = int(rc) if rc is not None else mp.exit_code
            mp.status = "stopped"
            mp.finished_at = mp.finished_at or time.time()
            mp.cond.notify_all()
            return {
                "ok": True,
                "proc_id": mp.proc_id,
                "pid": mp.pid,
                "status": mp.status,
                "exit_code": mp.exit_code,
            }

    def close_all(self) -> None:
        """Terminate all running managed processes cleanly on gateway shutdown."""
        with self._lock:
            procs = list(self._procs.values())
        for mp in procs:
            try:
                with mp.stdin_lock:
                    if mp.proc.stdin is not None and not mp.proc.stdin.closed:
                        try:
                            mp.proc.stdin.close()
                        except Exception:
                            pass
                if mp.proc.poll() is None:
                    try:
                        self._kill_tree_fn(mp.pid)
                    except Exception:
                        try:
                            mp.proc.kill()
                        except Exception:
                            pass
                    try:
                        mp.proc.wait(timeout=1.5)
                    except Exception:
                        pass
                with mp.lock:
                    rc = mp.proc.poll()
                    mp.exit_code = int(rc) if rc is not None else mp.exit_code
                    if mp.status == "running":
                        mp.status = "stopped"
                    mp.finished_at = mp.finished_at or time.time()
                    mp.cond.notify_all()
            except Exception:
                pass
