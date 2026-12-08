#!/usr/bin/env python3
"""
REST route factory (`build_rest_routes(ctx)`) for Task-Gateway.

Builds all `/health`, `/v1/*`, and `/jobs*` Starlette Routes bound to a specific
`GatewayContext`, plus the handler dispatch dictionary consumed by `mcp_server`.
"""

from __future__ import annotations

import asyncio
import base64
import errno
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.error
import urllib.request

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from . import code_tools
from . import desktop_bridge
from . import mcp_server
from .context import PY_SEARCH_SKIP_DIRS, GatewayContext
from .exec_policy import (
    NPM_BUN_ALLOWED_SCRIPTS,
    _active_git_allowed_subcommands,
    _build_allowlisted_argv,
    _build_shell_argv,
    _decode_bytes,
    _find_rg_exec,
    _format_proc_output,
    _is_pure_sleep_command,
    _is_tool_call_readonly,
    _run_sync_proc,
    _safe_subprocess_env,
    _timeout_partial_json,
)
from .file_ops import (
    _PatchPlanError,
    _atomic_write_bytes,
    _detect_image_mime,
    _execute_multi_file_patch,
    _execute_single_search,
    _get_shell_dialect,
    _plan_single_file_patch,
    _read_bounded_image,
    _safe_create_checkpoint,
    _spec_collect_git,
    _spec_collect_hub,
    _spec_collect_ports,
    _spec_collect_runtime,
    _spec_collect_tree,
    _stream_read_file_slice,
    _validate_recursive_delete_subtree,
    list_workspace_tree_bfs,
)
from .jobs_store import (
    _cancel_job_by_id,
    _db_exec,
    _get_active_wait_targets,
    _get_or_create_job_event,
    _prune_old_jobs,
    _run_job_worker,
    _wait_for_job_done,
)
from .verify_and_compact import (
    MAX_COMPACT_OUTPUT_CHARS,
    compact_command_output,
    run_inline_verify,
    validate_verify_spec,
)
from .security import (
    BodyTooLargeError,
    GatewayPermissionError,
    _check_auth_async,
    _check_write_allowed,
    _client_ip,
    _error_json,
    _format_display_rel,
    _get_mount_mode,
    _is_link_or_junction,
    _is_os_protected_system_path,
    _is_sensitive_path,
    _read_json_body,
    _sanitize_args_for_audit,
    audit_event,
    resolve_workspace_path,
    resolve_workspace_path_with_root,
)


class _NoRedirectLocal(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def build_rest_routes(ctx: GatewayContext) -> tuple[list[Route], dict[str, Any]]:
    """Return `(routes, mcp_handlers)` bound strictly to `ctx`."""

    async def handle_health(request: Request) -> JSONResponse:
        auth = request.headers.get("authorization", "").strip()
        setup_req = ctx.runtime.is_setup_required()
        if not auth:
            payload: dict[str, Any] = {"ok": True, "service": "task-gateway", "authenticated": False}
            if setup_req:
                payload["setup_required"] = True
            return JSONResponse(payload)
        if setup_req:
            return JSONResponse({"ok": True, "service": "task-gateway", "authenticated": False, "setup_required": True})
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        return JSONResponse({"ok": True, "service": "task-gateway", "authenticated": True})

    async def handle_spec(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        snap = ctx.runtime.snapshot()
        eff_ro = bool(snap["read_only"])
        eff_shell = bool(snap["allow_shell"]) and not eff_ro
        eff_desktop = bool(snap.get("allow_desktop_handoff", False)) and not eff_ro
        eff_clip_read = bool(snap.get("allow_clipboard_read", False)) and eff_desktop
        active_search_engine = "python" if (ctx.search_engine_pref == "python" or not _find_rg_exec(ctx)) else "rg"
        endpoints: dict[str, str] = {
            "GET /health": "Minimal liveness check (unauthenticated when Authorization header is omitted; audited & throttled when present)",
            "GET /v1/spec": "Authenticated API specification & limits (optional ?include=tree,git,runtime,ports,hub)",
            "GET /v1/files/list": "Query params: path (default '.' or '@mount/...'), depth (1..4)",
            "POST /v1/files/glob": "JSON: {pattern, path='.', max_results=200} -> fast recursive filename/path glob",
            "POST /v1/files/search": "JSON: {pattern, path='.', glob='', max_results=50, output_mode='content', context_lines=0, case_sensitive=true}",
            "POST /v1/files/search_batch": "JSON: {queries:[{type:'search'|'glob'|'outline', ...}], max_total_chars=60000} -> 1..8 concurrent queries in 1 roundtrip",
            "POST /v1/files/outline": "JSON: {path, max_symbols=200} -> zero-dep AST/regex code symbol & heading outline",
            "POST /v1/files/read": "JSON: {path, start_line=1, end_line=200, line_numbers=false} -> returns has_more & next_start_line (up to 800 lines)",
            "POST /v1/files/read_batch": "JSON: {items:[{path, start_line=1, end_line=120, line_numbers?}], line_numbers=false} -> read up to 10 slices / 2000 total lines",
            "POST /v1/files/read_image": "JSON: {path} -> read PNG/JPEG/WebP/GIF inside workspace (<=4 MiB, magic-byte verified)",
            "POST /v1/net/local_http": "JSON: {port, path='/', method='GET', headers={}, body=null, timeout_sec=5} -> loopback-only local dev server probe (SSRF-proof)",
            "POST /v1/exec": "Sync allowlisted tool (<=30s): {tool, args:[], cwd='.', timeout_sec=20}",
            "GET /jobs": "List recent jobs (?limit=20)",
            "GET /jobs/{job_id}": "Poll live streaming async job status & redacted output (?wait_sec=0..25&stdout_offset=N&stderr_offset=N&tail_chars=N)",
            "GET /v1/checkpoints": "List recent pre-mutation rollback snapshots (?limit=30)",
            "GET /v1/checkpoints/{cp_id}/diff": "Unified redacted diff for a snapshot vs current disk state",
        }
        if not eff_ro:
            endpoints.update(
                {
                    "POST /v1/files/patch": "JSON: {path, edits:[...]} or {files:[{path, edits:[...]}]} (up to 4 MiB; preserves CRLF/BOM/encoding; auto-checkpoint)",
                    "POST /v1/files/patch_multi": "JSON: {files:[{path, edits:[...]}]} -> atomic multi-file patch with rollback (validates all before writing any; auto-checkpoint)",
                    "POST /v1/files/write": "JSON: {path, content, overwrite=false} (up to 2 MiB default; auto-checkpoint)",
                    "POST /v1/files/move": "JSON: {src, dst, overwrite=false} -> rename/move inside workspace (auto-checkpoint)",
                    "POST /v1/files/delete": "JSON: {path, allow_empty_dir=false, recursive=false} -> delete file, empty dir, or safe subtree (auto-checkpoint)",
                    "POST /v1/checkpoints/{cp_id}/restore": "Atomically roll back files captured in a checkpoint",
                    "POST /jobs": "Async allowlisted job (<=600s, wait_sec 0..25 event-driven): {tool, args:[], cwd='.', timeout_sec=300, wait_sec=0}",
                    "POST /jobs/{job_id}/cancel": "Terminate running async job",
                }
            )
        allowed_tools = (
            ["git", "rg", "session_sync", "wt"]
            if eff_ro
            else [
                "git", "rg", "pytest", "python_check", "npm_test", "bun_test",
                "go_test", "cargo_check", "session_sync", "wt",
            ]
        )
        try:
            mcp_tool_names = mcp_server.list_effective_tool_names(
                allow_shell=eff_shell,
                read_only=eff_ro,
                allow_desktop_handoff=eff_desktop,
            )
        except TypeError:
            mcp_tool_names = mcp_server.list_effective_tool_names(allow_shell=eff_shell, read_only=eff_ro)
        bridged_names = [t["name"] for t in ctx.mcp_hub.list_exposed_tools(read_only=eff_ro)]
        if eff_shell:
            endpoints["POST /v1/shell"] = "Sync workspace-jailed shell command (<=30s; pure sleep rejected): {command, cwd='.', timeout_sec=20}"
            endpoints["POST /v1/procs/start"] = "Start persistent dev server / interactive process: {command, cwd='.', label='', ready_pattern='', wait_port=0, wait_timeout_sec=0}"
            endpoints["POST /v1/procs/read"] = "Read incremental output by monotonic cursor: {proc_id, cursor=0, max_chars=16000, wait_sec=0..25, wait_pattern=''}"
            endpoints["POST /v1/procs/write"] = "Write stdin or send Ctrl+C to a persistent process: {proc_id, input='', send_ctrl_c=false, wait_sec=0..15, wait_pattern=''}"
            endpoints["GET /v1/procs/list"] = "List running and recent persistent processes"
            endpoints["POST /v1/procs/stop"] = "Stop a persistent process tree: {proc_id}"
            allowed_tools.append("shell")
        if eff_desktop:
            endpoints["POST /v1/desktop/handoff"] = "Opt-in local desktop handoff: {action:'open_url'|'open_file'|'notify'|'clipboard_write'|'clipboard_read', ...}"

        spec_payload: dict[str, Any] = {
            "ok": True,
            "version": mcp_server.MCP_SERVER_VERSION,
            "os": sys.platform,
            "shell_dialect": _get_shell_dialect(ctx),
            "security_profile": snap["security_profile"],
            "workspace_root": str(snap["workspace_root"]),
            "extra_roots": {m["alias"]: str(m["path"]) for m in snap["extra_mounts"]},
            "extra_mounts": [{"alias": m["alias"], "path": str(m["path"]), "mode": m["mode"]} for m in snap["extra_mounts"]],
            "search_engine": active_search_engine,
            "read_only": eff_ro,
            "writes_paused": ctx.is_writes_paused(),
            "allow_shell": eff_shell,
            "allow_desktop_handoff": eff_desktop,
            "desktop_handoff_enabled": eff_desktop,
            "allow_clipboard_read": eff_clip_read,
            "mcp_endpoint": "/mcp",
            "oauth_metadata": "/.well-known/oauth-protected-resource",
            "mcp_tools": mcp_tool_names + bridged_names,
            "endpoints": endpoints,
            "allowed_tools": allowed_tools,
            "git_allowed_subcommands": sorted(_active_git_allowed_subcommands(ctx)),
            "npm_bun_allowed_scripts": sorted(NPM_BUN_ALLOWED_SCRIPTS),
            "limits": {
                "max_request_body_bytes": ctx.max_request_body_bytes,
                "max_read_lines": ctx.max_read_lines,
                "max_batch_read_items": ctx.max_batch_read_items,
                "max_batch_read_total_lines": ctx.max_batch_read_total_lines,
                "max_read_file_bytes": ctx.max_read_file_bytes,
                "max_image_read_bytes": ctx.max_image_read_bytes,
                "max_file_write_bytes": ctx.max_file_write_bytes,
                "max_file_patch_bytes": ctx.max_file_patch_bytes,
                "max_multi_patch_files": ctx.max_multi_patch_files,
                "max_output_chars": ctx.max_output_chars,
                "max_sync_timeout": ctx.max_sync_timeout,
                "max_job_timeout": ctx.max_job_timeout,
                "max_wait_sec": 25,
                "max_concurrent_sync": ctx.max_concurrent_sync,
                "max_concurrent_jobs": ctx.max_concurrent_jobs,
                "max_queued_jobs": ctx.max_queued_jobs,
            },
        }

        include_raw = (request.query_params.get("include") or "").strip()
        if include_raw:
            requested = [s.strip().lower() for s in include_raw.split(",") if s.strip()]
            valid_sections = ("tree", "git", "runtime", "ports", "hub")
            wanted = [s for s in dict.fromkeys(requested) if s in valid_sections]
            ws = snap["workspace_root"]
            try:
                tree_max = max(10, min(120, int(request.query_params.get("tree_max_entries", "60"))))
            except ValueError:
                tree_max = 60

            async def _run_section(sec_name: str) -> tuple[str, dict[str, Any]]:
                try:
                    if sec_name == "tree":
                        data = await asyncio.wait_for(asyncio.to_thread(_spec_collect_tree, ctx, ws, tree_max, 1.5), timeout=2.5)
                    elif sec_name == "git":
                        data = await asyncio.wait_for(asyncio.to_thread(_spec_collect_git, ctx, ws, 1.5), timeout=2.5)
                    elif sec_name == "runtime":
                        data = await asyncio.wait_for(asyncio.to_thread(_spec_collect_runtime, ctx, eff_shell), timeout=2.5)
                    elif sec_name == "ports":
                        data = await asyncio.wait_for(asyncio.to_thread(_spec_collect_ports, ctx, eff_shell), timeout=2.5)
                    elif sec_name == "hub":
                        data = await asyncio.wait_for(asyncio.to_thread(_spec_collect_hub, ctx), timeout=2.5)
                    else:
                        return sec_name, {"ok": False, "error": f"Unknown section: {sec_name}"}
                    return sec_name, data
                except asyncio.TimeoutError:
                    return sec_name, {"ok": False, "timed_out": True, "error": f"Section '{sec_name}' timed out (>2.5s)"}
                except Exception as exc:
                    return sec_name, {"ok": False, "error": ctx.redact(str(exc))}

            if wanted:
                task_map = {s: asyncio.create_task(_run_section(s)) for s in wanted}
                done_tasks, pending_tasks = await asyncio.wait(task_map.values(), timeout=3.0)
                for t in pending_tasks:
                    t.cancel()
                if pending_tasks:
                    await asyncio.gather(*pending_tasks, return_exceptions=True)
                for sec_name, task in task_map.items():
                    if task in done_tasks and not task.cancelled():
                        try:
                            _, sec_data = task.result()
                            spec_payload[sec_name] = sec_data
                        except Exception as exc:
                            spec_payload[sec_name] = {"ok": False, "error": ctx.redact(str(exc))}
                    else:
                        spec_payload[sec_name] = {
                            "ok": False,
                            "timed_out": True,
                            "error": f"Section '{sec_name}' timed out (>3.0s budget)",
                        }

        return JSONResponse(spec_payload)

    async def handle_files_list(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            depth = max(1, min(4, int(request.query_params.get("depth", "2"))))
            resolved, rel, base_root, root_prefix = resolve_workspace_path_with_root(
                ctx, request.query_params.get("path", "."), must_exist=True
            )
            if not resolved.is_dir():
                return _error_json(ctx, 400, "Target path is not a directory")
            entries, truncated, timed_out = await asyncio.to_thread(
                list_workspace_tree_bfs, ctx, resolved, base_root, root_prefix, depth
            )
            audit_event(ctx, ip, "GET", "/v1/files/list", 200, {"path": rel, "count": len(entries)})
            resp_body: dict[str, Any] = {
                "ok": True,
                "path": rel,
                "count": len(entries),
                "truncated": truncated,
                "entries": entries,
            }
            if timed_out:
                resp_body["timed_out"] = True
            return JSONResponse(resp_body)
        except PermissionError as e:
            audit_event(ctx, ip, "GET", "/v1/files/list", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check path stays inside WORKSPACE_ROOT."))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_files_search(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            pattern = str(body.get("pattern", "")).strip()
            if not pattern:
                return _error_json(ctx, 400, "pattern is required")
            glob_pat = str(body.get("glob", "")).strip()
            if glob_pat and (glob_pat.startswith("-") or "\x00" in glob_pat):
                return _error_json(
                    ctx,
                    400,
                    "Invalid glob pattern",
                    hint="Pass a plain glob like '*.py' or 'src/**/*.ts' without leading '-' or NUL bytes.",
                )
            max_results = max(1, min(200, int(body.get("max_results", 50))))
            output_mode = str(body.get("output_mode", "content") or "content").strip().lower()
            context_lines = int(body.get("context_lines", 0) or 0)
            case_sensitive = bool(body.get("case_sensitive", True))
            path_raw = str(body.get("path", ".") or ".")

            res = await _execute_single_search(
                ctx,
                pattern=pattern,
                path_raw=path_raw,
                glob_pat=glob_pat,
                max_results=max_results,
                output_mode=output_mode,
                context_lines=context_lines,
                case_sensitive=case_sensitive,
            )
            audit_event(
                ctx,
                ip,
                "POST",
                "/v1/files/search",
                200,
                {
                    "path": res["path"],
                    "pattern": ctx.redact(pattern)[:120],
                    "engine": res["engine"],
                    "output_mode": res["output_mode"],
                    "matches": res["count"],
                },
            )
            return JSONResponse(res)
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/files/search", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check path stays inside WORKSPACE_ROOT and is not sensitive."))
        except RuntimeError as e:
            return _error_json(
                ctx,
                400,
                str(e),
                hint="Install ripgrep (rg) or leave TASK_GATEWAY_SEARCH_ENGINE=auto to use the built-in Python fallback.",
            )
        except ValueError as e:
            return _error_json(ctx, 400, str(e), hint="Check that pattern is a valid regex and parameters are well-formed.")
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_files_search_batch(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            queries = body.get("queries")
            if not isinstance(queries, list) or not queries:
                return _error_json(ctx, 400, "'queries' must be a non-empty list of 1..8 search/glob/outline query objects")
            if len(queries) > 8:
                return _error_json(ctx, 400, "Too many batch search queries (max 8)")
            max_total_chars = max(2000, min(120000, int(body.get("max_total_chars", 60000) or 60000)))

            async def _run_one(idx: int, q: Any) -> dict[str, Any]:
                if not isinstance(q, dict):
                    return {"ok": False, "index": idx, "error": "query item must be an object"}
                qtype = str(q.get("type", "search") or "search").strip().lower()
                try:
                    if qtype == "search":
                        pat = str(q.get("pattern", "")).strip()
                        res = await _execute_single_search(
                            ctx,
                            pattern=pat,
                            path_raw=str(q.get("path", ".") or "."),
                            glob_pat=str(q.get("glob", "") or "").strip(),
                            max_results=max(1, min(100, int(q.get("max_results", 30) or 30))),
                            output_mode=str(q.get("output_mode", "content") or "content"),
                            context_lines=int(q.get("context_lines", 0) or 0),
                            case_sensitive=bool(q.get("case_sensitive", True)),
                        )
                        return {"index": idx, "type": "search", "pattern": ctx.redact(pat)[:120], **res}
                    if qtype == "glob":
                        pat = str(q.get("pattern", "")).strip()
                        if not pat or "\x00" in pat:
                            return {"ok": False, "index": idx, "type": "glob", "error": "pattern is required"}
                        cap = max(1, min(min(ctx.max_glob_results, 200), int(q.get("max_results", 30) or 30)))
                        resolved, rel, base_root, root_prefix = resolve_workspace_path_with_root(
                            ctx, str(q.get("path", ".") or "."), must_exist=True
                        )
                        if not resolved.is_dir():
                            return {"ok": False, "index": idx, "type": "glob", "error": "Target path is not a directory"}
                        async with ctx.get_sync_semaphore():
                            matches, truncated = await asyncio.to_thread(
                                code_tools.glob_workspace_files,
                                base_root,
                                resolved,
                                pat,
                                max_results=cap,
                                is_sensitive_fn=lambda p, rp: _is_sensitive_path(ctx, p, rp, base_root=base_root),
                                is_link_fn=_is_link_or_junction,
                                skip_dirs=PY_SEARCH_SKIP_DIRS,
                                rel_prefix=root_prefix,
                            )
                        return {
                            "ok": True,
                            "index": idx,
                            "type": "glob",
                            "path": rel,
                            "pattern": pat,
                            "count": len(matches),
                            "truncated": truncated,
                            "matches": matches,
                        }
                    if qtype == "outline":
                        raw_p = str(q.get("path", "") or "").strip()
                        if not raw_p:
                            return {"ok": False, "index": idx, "type": "outline", "error": "path is required"}
                        max_syms = max(1, min(500, int(q.get("max_symbols", 150) or 150)))
                        resolved, rel = resolve_workspace_path(ctx, raw_p, must_exist=True, reject_links=True)
                        if not resolved.is_file():
                            return {"ok": False, "index": idx, "type": "outline", "error": "Target path is not a regular file"}
                        st_size = resolved.stat().st_size
                        if st_size > ctx.max_outline_file_bytes:
                            return {
                                "ok": False,
                                "index": idx,
                                "type": "outline",
                                "path": rel,
                                "error": f"File exceeds {ctx.max_outline_file_bytes // (1024 * 1024)} MiB outline limit",
                            }

                        def _do_out() -> dict[str, Any] | None:
                            raw = resolved.read_bytes()
                            if b"\x00" in raw[:4096]:
                                return None
                            out = code_tools.extract_code_outline(resolved, _decode_bytes(raw), max_symbols=max_syms)
                            for sym in out["symbols"]:
                                sym["signature"] = ctx.redact(str(sym.get("signature", "")))
                            return out

                        async with ctx.get_sync_semaphore():
                            outline = await asyncio.to_thread(_do_out)
                        if outline is None:
                            return {"ok": False, "index": idx, "type": "outline", "path": rel, "error": "Binary file refused"}
                        return {"ok": True, "index": idx, "type": "outline", "path": rel, **outline}
                    return {
                        "ok": False,
                        "index": idx,
                        "type": qtype,
                        "error": f"Unsupported query type {qtype!r}; expected 'search', 'glob', or 'outline'",
                    }
                except Exception as exc:
                    return {"ok": False, "index": idx, "type": qtype, "error": ctx.redact(str(exc))}

            raw_results = list(await asyncio.gather(*(_run_one(i, q) for i, q in enumerate(queries))))
            budget_used = 0
            budget_truncated = False
            final_results: list[dict[str, Any]] = []
            for item in raw_results:
                if budget_used >= max_total_chars:
                    budget_truncated = True
                    final_results.append(
                        {
                            "ok": False,
                            "index": item.get("index"),
                            "type": item.get("type"),
                            "truncated": True,
                            "error": f"max_total_chars budget ({max_total_chars}) exhausted",
                        }
                    )
                    continue
                rem = max_total_chars - budget_used
                ser = json.dumps(item, ensure_ascii=False)
                if len(ser) > rem:
                    budget_truncated = True
                    trimmed = dict(item)
                    trimmed["truncated"] = True
                    if isinstance(trimmed.get("matches"), list):
                        kept: list[str] = []
                        used_m = 256
                        for m_ln in trimmed["matches"]:
                            if used_m + len(str(m_ln)) + 4 > rem:
                                break
                            kept.append(m_ln)
                            used_m += len(str(m_ln)) + 4
                        trimmed["matches"] = kept
                        trimmed["count"] = len(kept)
                    elif isinstance(trimmed.get("symbols"), list):
                        kept_s: list[Any] = []
                        used_s = 256
                        for sym in trimmed["symbols"]:
                            s_len = len(json.dumps(sym, ensure_ascii=False)) + 2
                            if used_s + s_len > rem:
                                break
                            kept_s.append(sym)
                            used_s += s_len
                        trimmed["symbols"] = kept_s
                        trimmed["count"] = len(kept_s)
                    ser = json.dumps(trimmed, ensure_ascii=False)
                    budget_used += len(ser)
                    final_results.append(trimmed)
                else:
                    budget_used += len(ser)
                    final_results.append(item)

            ok_cnt = sum(1 for r in final_results if r.get("ok"))
            audit_event(
                ctx,
                ip,
                "POST",
                "/v1/files/search_batch",
                200,
                {"count": len(queries), "requested": len(queries), "succeeded": ok_cnt, "budget_truncated": budget_truncated},
            )
            return JSONResponse(
                {
                    "ok": True,
                    "count": len(final_results),
                    "succeeded": ok_cnt,
                    "budget_truncated": budget_truncated,
                    "results": final_results,
                }
            )
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_files_glob(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            pattern = str(body.get("pattern", "")).strip()
            if not pattern or "\x00" in pattern:
                return _error_json(ctx, 400, "pattern is required (e.g. '**/*.py' or 'src/**/*.{ts,tsx}')")
            max_results = max(1, min(ctx.max_glob_results, int(body.get("max_results", 200))))
            resolved, rel, base_root, root_prefix = resolve_workspace_path_with_root(
                ctx, str(body.get("path", ".")), must_exist=True
            )
            if not resolved.is_dir():
                return _error_json(ctx, 400, "Target path is not a directory")
            matches, truncated = await asyncio.to_thread(
                code_tools.glob_workspace_files,
                base_root,
                resolved,
                pattern,
                max_results=max_results,
                is_sensitive_fn=lambda p, rp: _is_sensitive_path(ctx, p, rp, base_root=base_root),
                is_link_fn=_is_link_or_junction,
                skip_dirs=PY_SEARCH_SKIP_DIRS,
                rel_prefix=root_prefix,
            )
            audit_event(ctx, ip, "POST", "/v1/files/glob", 200, {"path": rel, "pattern": pattern[:80], "count": len(matches)})
            return JSONResponse({"ok": True, "path": rel, "pattern": pattern, "count": len(matches), "truncated": truncated, "matches": matches})
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/files/glob", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check path stays inside WORKSPACE_ROOT."))
        except FileNotFoundError as e:
            return _error_json(ctx, 404, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_files_outline(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            max_symbols = max(1, min(500, int(body.get("max_symbols", 200))))
            resolved, rel = resolve_workspace_path(ctx, str(body.get("path", "")), must_exist=True, reject_links=True)
            if not resolved.is_file():
                return _error_json(ctx, 400, "Target path is not a regular file")
            st_size = resolved.stat().st_size
            if st_size > ctx.max_outline_file_bytes:
                return _error_json(
                    ctx,
                    413,
                    f"File exceeds {ctx.max_outline_file_bytes // (1024 * 1024)} MiB outline limit ({st_size} bytes)",
                )

            def _do_outline() -> dict[str, Any] | None:
                raw = resolved.read_bytes()
                if b"\x00" in raw[:4096]:
                    return None
                text = _decode_bytes(raw)
                out = code_tools.extract_code_outline(resolved, text, max_symbols=max_symbols)
                for sym in out["symbols"]:
                    sym["signature"] = ctx.redact(str(sym.get("signature", "")))
                return out

            outline = await asyncio.to_thread(_do_outline)
            if outline is None:
                return _error_json(ctx, 400, "Binary file refused")
            audit_event(ctx, ip, "POST", "/v1/files/outline", 200, {"path": rel, "count": outline["count"], "parser": outline["parser"]})
            return JSONResponse({"ok": True, "path": rel, **outline})
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/files/outline", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Target a non-sensitive file inside WORKSPACE_ROOT."))
        except FileNotFoundError as e:
            return _error_json(ctx, 404, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_files_read_batch(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            items = body.get("items")
            if not isinstance(items, list) or not items:
                return _error_json(ctx, 400, "'items' must be a non-empty list of {path, start_line?, end_line?}")
            if len(items) > ctx.max_batch_read_items:
                return _error_json(ctx, 400, f"Too many batch items (max {ctx.max_batch_read_items})")
            default_line_numbers = bool(body.get("line_numbers", False))

            def _process_batch() -> list[dict[str, Any]]:
                results: list[dict[str, Any]] = []
                remaining_lines = ctx.max_batch_read_total_lines
                for idx, it in enumerate(items):
                    if not isinstance(it, dict):
                        results.append({"ok": False, "index": idx, "error": "item must be an object"})
                        continue
                    raw_p = str(it.get("path", "")).strip()
                    if not raw_p:
                        results.append({"ok": False, "index": idx, "error": "path is required"})
                        continue
                    if remaining_lines <= 0:
                        results.append({"ok": False, "path": raw_p, "error": f"batch line budget ({ctx.max_batch_read_total_lines}) exhausted"})
                        continue
                    try:
                        start_line = max(1, int(it.get("start_line", 1)))
                        req_end = int(it.get("end_line", start_line + 119))
                        item_line_numbers = bool(it.get("line_numbers", default_line_numbers))
                        cap_span = min(ctx.max_read_lines, remaining_lines)
                        end_line = max(start_line, min(start_line + cap_span - 1, req_end))
                        resolved, rel = resolve_workspace_path(ctx, raw_p, must_exist=True)
                        if not resolved.is_file():
                            results.append({"ok": False, "path": rel, "error": "Not a file"})
                            continue
                        st_size = resolved.stat().st_size
                        if st_size > ctx.max_read_file_bytes:
                            results.append({"ok": False, "path": rel, "error": f"File exceeds {ctx.max_read_file_bytes // (1024 * 1024)} MiB limit"})
                            continue
                        is_text, total, selected = _stream_read_file_slice(resolved, start_line, end_line)
                        if not is_text:
                            results.append({"ok": False, "path": rel, "error": "Binary file refused"})
                            continue
                        actual_end = min(end_line, total)
                        has_more = total > actual_end
                        remaining_lines -= len(selected)
                        formatted_lines = (
                            [f"L{start_line + off}: {ln}" for off, ln in enumerate(selected)]
                            if item_line_numbers
                            else selected
                        )
                        results.append(
                            {
                                "ok": True,
                                "path": rel,
                                "total_lines": total,
                                "start_line": start_line,
                                "end_line": actual_end,
                                "has_more": has_more,
                                "next_start_line": (actual_end + 1) if has_more else None,
                                "content": ctx.redact("\n".join(formatted_lines)),
                            }
                        )
                    except PermissionError as exc:
                        results.append({"ok": False, "path": raw_p, "error": ctx.redact(str(exc))})
                    except FileNotFoundError as exc:
                        results.append({"ok": False, "path": raw_p, "error": ctx.redact(str(exc))})
                    except Exception as exc:
                        results.append({"ok": False, "path": raw_p, "error": ctx.redact(str(exc))})
                return results

            results = await asyncio.to_thread(_process_batch)
            ok_cnt = sum(1 for r in results if r.get("ok"))
            audit_event(ctx, ip, "POST", "/v1/files/read_batch", 200, {"count": len(items), "requested": len(items), "succeeded": ok_cnt})
            return JSONResponse({"ok": True, "count": len(results), "succeeded": ok_cnt, "results": results})
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_local_http(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            raw_port = body.get("port")
            if isinstance(raw_port, bool) or not isinstance(raw_port, int):
                return _error_json(ctx, 400, "'port' must be an integer between 1024 and 65535")
            if not (1024 <= raw_port <= 65535):
                return _error_json(ctx, 403, f"Port {raw_port} outside allowed loopback range (1024..65535)")
            if raw_port == ctx.bind_port:
                audit_event(ctx, ip, "POST", "/v1/net/local_http", 403, {"port": raw_port, "reason": "self_port_blocked"})
                return _error_json(
                    ctx,
                    403,
                    f"Refusing to probe the gateway's own control port ({ctx.bind_port})",
                    hint="local_http_check is strictly for probing your local dev servers (e.g. 3000, 5173, 8000).",
                )
            method = str(body.get("method", "GET")).strip().upper()
            allowed_methods = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
            if method not in allowed_methods:
                return _error_json(ctx, 400, f"Unsupported method '{method}' (allowed: {', '.join(allowed_methods)})")
            if method not in ("GET", "HEAD"):
                w_err = _check_write_allowed(ctx, ip, "POST", "/v1/net/local_http")
                if w_err is not None:
                    return w_err

            raw_path = str(body.get("path", "/")).strip() or "/"
            if (
                not raw_path.startswith("/")
                or any(c in raw_path for c in ("\r", "\n", "\x00", " ", "\t"))
                or "://" in raw_path
                or raw_path.startswith("//")
            ):
                return _error_json(ctx, 400, "Invalid path (must start with single '/' and contain no whitespace or scheme)")

            timeout_sec = max(1, min(15, int(body.get("timeout_sec", 5))))
            req_headers: dict[str, str] = {}
            raw_hdrs = body.get("headers")
            if isinstance(raw_hdrs, dict):
                for k, v in list(raw_hdrs.items())[:16]:
                    ks = str(k).strip()
                    vs = str(v).strip()
                    if not ks or ks.lower() in ("host", "proxy-authorization", "x-forwarded-for", "x-forwarded-host", "x-gembridge-ui-csrf"):
                        continue
                    if any(c in ks or c in vs for c in ("\r", "\n", "\x00")):
                        continue
                    req_headers[ks] = vs[:512]

            payload_bytes: bytes | None = None
            if method in ("POST", "PUT", "PATCH", "DELETE") and body.get("body") is not None:
                raw_b = body.get("body")
                if isinstance(raw_b, (dict, list)):
                    payload_bytes = json.dumps(raw_b, ensure_ascii=False).encode("utf-8")
                    req_headers.setdefault("Content-Type", "application/json")
                else:
                    payload_bytes = str(raw_b).encode("utf-8")
                if len(payload_bytes) > 64 * 1024:
                    return _error_json(ctx, 413, "Probe request body exceeds 64 KiB limit")

            target_url = f"http://127.0.0.1:{raw_port}{raw_path}"
            max_body_bytes = ctx.max_local_http_body_bytes

            def _probe() -> dict[str, Any]:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectLocal())
                req = urllib.request.Request(target_url, data=payload_bytes, headers=req_headers, method=method)
                t0 = time.monotonic()
                try:
                    with opener.open(req, timeout=timeout_sec) as resp:
                        raw = resp.read(max_body_bytes + 1)
                        st = resp.status
                        hdrs = {k.lower(): ctx.redact(v) for k, v in list(resp.headers.items())[:24]}
                except urllib.error.HTTPError as exc:
                    raw = exc.read(max_body_bytes + 1)
                    st = exc.code
                    hdrs = {k.lower(): ctx.redact(v) for k, v in list(exc.headers.items())[:24]}
                elapsed = round(time.monotonic() - t0, 3)
                trunc = len(raw) > max_body_bytes
                text_body = ctx.redact(_decode_bytes(raw[:max_body_bytes]))
                return {
                    "ok": True,
                    "url": target_url,
                    "method": method,
                    "status_code": st,
                    "elapsed_sec": elapsed,
                    "truncated": trunc,
                    "headers": hdrs,
                    "body": text_body,
                }

            res = await asyncio.to_thread(_probe)
            audit_event(ctx, ip, "POST", "/v1/net/local_http", 200, {"port": raw_port, "method": method, "path": raw_path[:80], "status": res["status_code"]})
            return JSONResponse(res)
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except urllib.error.URLError as e:
            return _error_json(ctx, 502, f"Local loopback probe failed: {e.reason}", hint="Check that your local dev server is listening on 127.0.0.1:<port>.")
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_files_read(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            start_line = max(1, int(body.get("start_line", 1)))
            end_line = max(start_line, min(start_line + ctx.max_read_lines - 1, int(body.get("end_line", start_line + 199))))
            line_numbers = bool(body.get("line_numbers", False))
            resolved, rel = resolve_workspace_path(ctx, str(body.get("path", "")), must_exist=True)
            if not resolved.is_file():
                return _error_json(ctx, 400, "Not a file")
            st_size = resolved.stat().st_size
            if st_size > ctx.max_read_file_bytes:
                return _error_json(
                    ctx,
                    413,
                    f"File exceeds {ctx.max_read_file_bytes // (1024 * 1024)} MiB read limit ({st_size} bytes)",
                    hint="Use POST /v1/files/search or tool='rg' to inspect targeted lines in large files.",
                )
            is_text, total, selected = await asyncio.to_thread(_stream_read_file_slice, resolved, start_line, end_line)
            if not is_text:
                return _error_json(ctx, 400, "Binary file refused")
            actual_end = min(end_line, total)
            has_more = total > actual_end
            next_start = (actual_end + 1) if has_more else None
            formatted_lines = (
                [f"L{start_line + off}: {ln}" for off, ln in enumerate(selected)]
                if line_numbers
                else selected
            )
            content = ctx.redact("\n".join(formatted_lines))
            audit_event(ctx, ip, "POST", "/v1/files/read", 200, {"path": rel, "lines": f"{start_line}-{actual_end}"})
            return JSONResponse(
                {
                    "ok": True,
                    "path": rel,
                    "total_lines": total,
                    "start_line": start_line,
                    "end_line": actual_end,
                    "has_more": has_more,
                    "next_start_line": next_start,
                    "content": content,
                }
            )
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/files/read", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Target a non-sensitive file inside WORKSPACE_ROOT."))
        except FileNotFoundError as e:
            return _error_json(ctx, 404, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    def _parse_bool_flag(raw: Any, default: bool = False) -> bool:
        if raw is None:
            return default
        if isinstance(raw, bool):
            return raw
        return str(raw).strip().lower() in ("1", "true", "yes", "on")

    def _prevalidate_patch_verify(body: dict[str, Any]) -> tuple[dict[str, Any] | None, bool, bool, int]:
        raw_verify = body.get("verify")
        if raw_verify is None or (isinstance(raw_verify, str) and not raw_verify.strip()):
            return None, False, True, MAX_COMPACT_OUTPUT_CHARS
        v_cwd = str(body.get("verify_cwd", ".") or ".")
        v_timeout = int(body.get("verify_timeout_sec", 20) or 20)
        rollback_on_fail = _parse_bool_flag(body.get("rollback_on_fail"), False)
        compact_flag = _parse_bool_flag(body.get("compact"), True)
        max_v_chars = max(300, min(16000, int(body.get("max_verify_chars", MAX_COMPACT_OUTPUT_CHARS) or MAX_COMPACT_OUTPUT_CHARS)))
        spec = validate_verify_spec(ctx, raw_verify, verify_cwd=v_cwd, verify_timeout_sec=v_timeout)
        return spec, rollback_on_fail, compact_flag, max_v_chars

    async def _finalize_patch_with_verify(
        ip: str,
        endpoint: str,
        resp: JSONResponse,
        verify_spec: dict[str, Any] | None,
        rollback_on_fail: bool,
        compact_flag: bool,
        max_v_chars: int,
    ) -> JSONResponse:
        if verify_spec is None or resp.status_code >= 400:
            return resp
        payload = json.loads(resp.body.decode("utf-8"))
        if not payload.get("ok"):
            return resp
        verify_res = await run_inline_verify(
            ctx,
            verify_spec,
            compact=compact_flag,
            max_verify_chars=max_v_chars,
        )
        cp_id = payload.get("checkpoint_id")
        payload["verify"] = verify_res
        if verify_res["ok"]:
            payload["rolled_back"] = False
            audit_event(
                ctx,
                ip,
                "POST",
                endpoint,
                200,
                {"verify_tool": verify_res["tool"], "verify_rc": 0, "elapsed_s": verify_res["elapsed_sec"]},
            )
            return JSONResponse(payload, status_code=200)

        rolled_back = False
        rollback_error = ""
        if rollback_on_fail and cp_id:
            try:
                await asyncio.to_thread(ctx.checkpoints.restore_checkpoint, str(cp_id))
                rolled_back = True
            except Exception as rb_exc:
                rollback_error = ctx.redact(str(rb_exc))
        payload["ok"] = False
        payload["patch_applied"] = not rolled_back
        payload["rolled_back"] = rolled_back
        if rollback_error:
            payload["rollback_error"] = rollback_error
        if rolled_back:
            payload["hint"] = f"Inline verify failed (exit_code={verify_res['exit_code']}); patch was atomically rolled back via checkpoint {cp_id}."
        elif cp_id:
            payload["hint"] = (
                f"Patch applied (checkpoint_id={cp_id}) but inline verify failed (exit_code={verify_res['exit_code']}); "
                f"fix or call checkpoints_manage(action='restore', cp_id='{cp_id}') to revert."
            )
        audit_event(
            ctx,
            ip,
            "POST",
            endpoint,
            200,
            {
                "verify_tool": verify_res["tool"],
                "verify_rc": verify_res["exit_code"],
                "rolled_back": rolled_back,
                "elapsed_s": verify_res["elapsed_sec"],
            },
        )
        return JSONResponse(payload, status_code=200)

    async def handle_files_patch_multi(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/files/patch_multi")
        if w_err is not None:
            return w_err
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            verify_spec, rollback_on_fail, compact_flag, max_v_chars = _prevalidate_patch_verify(body)
            resp = await _execute_multi_file_patch(ctx, ip, "/v1/files/patch_multi", body.get("files"))
            return await _finalize_patch_with_verify(
                ip, "/v1/files/patch_multi", resp, verify_spec, rollback_on_fail, compact_flag, max_v_chars
            )
        except _PatchPlanError as e:
            return _error_json(ctx, e.status, str(e), hint=e.hint)
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/files/patch_multi", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check all target paths are writable inside WORKSPACE_ROOT."))
        except FileNotFoundError as e:
            return _error_json(ctx, 404, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_files_patch(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/files/patch")
        if w_err is not None:
            return w_err
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            verify_spec, rollback_on_fail, compact_flag, max_v_chars = _prevalidate_patch_verify(body)
            if "files" in body and body.get("files") is not None:
                resp = await _execute_multi_file_patch(ctx, ip, "/v1/files/patch", body.get("files"))
                return await _finalize_patch_with_verify(
                    ip, "/v1/files/patch", resp, verify_spec, rollback_on_fail, compact_flag, max_v_chars
                )
            plan = await asyncio.to_thread(_plan_single_file_patch, ctx, str(body.get("path", "")), body.get("edits"))
            cp_id = await asyncio.to_thread(_safe_create_checkpoint, ctx, "files_patch", [(plan["resolved"], plan["rel"])])
            await asyncio.to_thread(_atomic_write_bytes, plan["resolved"], plan["out_bytes"])
            audit_event(ctx, ip, "POST", "/v1/files/patch", 200, {"path": plan["rel"], "edits": plan["edits_applied"]})
            base_resp = JSONResponse(
                {
                    "ok": True,
                    "path": plan["rel"],
                    "edits_applied": plan["edits_applied"],
                    "bytes": len(plan["out_bytes"]),
                    "eol": plan["eol"],
                    "encoding": plan["encoding"],
                    "checkpoint_id": cp_id,
                }
            )
            return await _finalize_patch_with_verify(
                ip, "/v1/files/patch", base_resp, verify_spec, rollback_on_fail, compact_flag, max_v_chars
            )
        except _PatchPlanError as e:
            return _error_json(ctx, e.status, str(e), hint=e.hint)
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/files/patch", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check target path is writable inside WORKSPACE_ROOT."))
        except FileNotFoundError as e:
            return _error_json(ctx, 404, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_files_write(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/files/write")
        if w_err is not None:
            return w_err
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            content = body.get("content")
            if not isinstance(content, str):
                return _error_json(ctx, 400, "content must be a string")
            resolved, rel = resolve_workspace_path(ctx, str(body.get("path", "")), for_write=True)
            if resolved.exists() and resolved.is_dir():
                return _error_json(ctx, 400, "Cannot overwrite a directory")
            if resolved.exists() and not bool(body.get("overwrite", False)):
                return _error_json(ctx, 409, "File already exists (pass overwrite:true)")
            out_bytes = content.encode("utf-8")
            if len(out_bytes) > ctx.max_file_write_bytes:
                return _error_json(
                    ctx,
                    413,
                    f"Content exceeds {ctx.max_file_write_bytes // 1024} KiB write limit",
                    hint=f"For edits to existing files up to {ctx.max_file_patch_bytes // (1024 * 1024)} MiB, use POST /v1/files/patch instead of full-file overwrite.",
                )
            cp_id = await asyncio.to_thread(_safe_create_checkpoint, ctx, "files_write", [(resolved, rel)])
            await asyncio.to_thread(_atomic_write_bytes, resolved, out_bytes)
            audit_event(ctx, ip, "POST", "/v1/files/write", 200, {"path": rel, "bytes": len(out_bytes)})
            return JSONResponse({"ok": True, "path": rel, "bytes": len(out_bytes), "checkpoint_id": cp_id})
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/files/write", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check target path is writable inside WORKSPACE_ROOT."))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_files_read_image(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            resolved, rel = resolve_workspace_path(ctx, str(body.get("path", "")), must_exist=True, reject_links=True)
            if _is_link_or_junction(resolved) or not resolved.is_file():
                return _error_json(ctx, 400, "Target path is not a regular file")
            st_size = resolved.stat().st_size
            if st_size <= 0:
                return _error_json(ctx, 400, "Image file is empty")
            if st_size > ctx.max_image_read_bytes:
                return _error_json(
                    ctx,
                    413,
                    f"Image exceeds {ctx.max_image_read_bytes // (1024 * 1024)} MiB limit ({st_size} bytes)",
                    hint="Resize or compress the image under 4 MiB before reading via files_read_image.",
                )
            raw = await asyncio.to_thread(_read_bounded_image, ctx, resolved)
            mime = _detect_image_mime(resolved, raw)
            if not mime:
                return _error_json(
                    ctx,
                    400,
                    "Unsupported or invalid image file (expected PNG, JPEG, WebP, or GIF matching file signature)",
                    hint="Use files_read for text/SVG files, or pass a valid .png/.jpg/.jpeg/.webp/.gif image.",
                )
            b64 = base64.b64encode(raw).decode("ascii")
            audit_event(ctx, ip, "POST", "/v1/files/read_image", 200, {"path": rel, "mime_type": mime, "bytes": len(raw)})
            return JSONResponse(
                {
                    "ok": True,
                    "path": rel,
                    "mime_type": mime,
                    "bytes": len(raw),
                    "data_base64": b64,
                }
            )
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep image files under {ctx.max_image_read_bytes // (1024 * 1024)} MiB.")
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/files/read_image", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Target a non-sensitive image inside WORKSPACE_ROOT."))
        except FileNotFoundError as e:
            return _error_json(ctx, 404, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_files_move(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/files/move")
        if w_err is not None:
            return w_err
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            src_raw = str(body.get("src", "")).strip()
            dst_raw = str(body.get("dst", "")).strip()
            if not src_raw or not dst_raw:
                return _error_json(ctx, 400, "Both 'src' and 'dst' paths are required")
            overwrite = bool(body.get("overwrite", False))
            src_res, src_rel, src_base_root, _ = resolve_workspace_path_with_root(
                ctx, src_raw, for_write=True, must_exist=True, reject_links=True
            )
            dst_res, dst_rel, _, _ = resolve_workspace_path_with_root(
                ctx, dst_raw, for_write=True, must_exist=False, reject_links=True
            )
            if _is_link_or_junction(src_res):
                return _error_json(ctx, 403, "Refusing to move symlink or junction")
            if src_rel == dst_rel:
                return JSONResponse({"ok": True, "src": src_rel, "dst": dst_rel, "note": "source and destination are identical"})
            if src_res.is_dir():
                try:
                    dst_res.relative_to(src_res)
                    return _error_json(ctx, 400, "Cannot move a directory inside itself")
                except ValueError:
                    pass
                if (
                    src_res == src_res.parent
                    or src_res == Path.home().resolve()
                    or _is_os_protected_system_path(src_res)
                    or (len(src_res.parts) == 2 and src_res.parts[1].lower() in ("users", "home"))
                ):
                    return _error_json(ctx, 403, f"Refusing to move protected system or home directory: {src_rel}")
                await asyncio.to_thread(_validate_recursive_delete_subtree, ctx, src_res, src_base_root)
            if dst_res.exists():
                if dst_res.is_dir():
                    return _error_json(ctx, 409, "Cannot overwrite an existing directory")
                if src_res.is_dir():
                    return _error_json(ctx, 409, "Cannot overwrite an existing file with a directory")
                if not overwrite:
                    return _error_json(ctx, 409, "Destination already exists (pass overwrite:true)")

            cp_id = await asyncio.to_thread(_safe_create_checkpoint, ctx, "files_move", [(src_res, src_rel), (dst_res, dst_rel)])

            def _do_move() -> None:
                dst_res.parent.mkdir(parents=True, exist_ok=True)
                if src_res.is_file() and dst_res.exists() and overwrite:
                    try:
                        os.replace(src_res, dst_res)
                    except OSError as exc:
                        if exc.errno != errno.EXDEV:
                            raise
                        tmp_dst = dst_res.with_name(f".{dst_res.name}.mv.{secrets.token_hex(6)}.tmp")
                        try:
                            shutil.copy2(str(src_res), str(tmp_dst))
                            os.replace(tmp_dst, dst_res)
                            src_res.unlink()
                        except Exception:
                            try:
                                tmp_dst.unlink(missing_ok=True)
                            except OSError:
                                pass
                            raise
                else:
                    shutil.move(str(src_res), str(dst_res))

            await asyncio.to_thread(_do_move)
            audit_event(ctx, ip, "POST", "/v1/files/move", 200, {"src": src_rel, "dst": dst_rel, "overwrite": overwrite})
            return JSONResponse({"ok": True, "src": src_rel, "dst": dst_rel, "checkpoint_id": cp_id})
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/files/move", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Both src and dst must be writable paths inside WORKSPACE_ROOT."))
        except FileNotFoundError as e:
            return _error_json(ctx, 404, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_files_delete(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/files/delete")
        if w_err is not None:
            return w_err
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            raw_path = str(body.get("path", "")).strip()
            if not raw_path:
                return _error_json(ctx, 400, "'path' is required")
            allow_empty_dir = bool(body.get("allow_empty_dir", False))
            recursive = bool(body.get("recursive", False))
            resolved, rel, base_root, _ = resolve_workspace_path_with_root(
                ctx, raw_path, for_write=True, must_exist=True, reject_links=True
            )
            if _is_link_or_junction(resolved):
                return _error_json(ctx, 403, "Refusing to delete symlink or junction")
            if resolved.is_dir():
                if recursive:
                    if (
                        resolved == resolved.parent
                        or resolved == Path.home().resolve()
                        or _is_os_protected_system_path(resolved)
                        or (len(resolved.parts) == 2 and resolved.parts[1].lower() in ("users", "home"))
                    ):
                        return _error_json(ctx, 403, f"Refusing recursive delete of protected system or home directory: {rel}")
                    await asyncio.to_thread(_validate_recursive_delete_subtree, ctx, resolved, base_root)
                    cp_id = await asyncio.to_thread(_safe_create_checkpoint, ctx, "files_delete", [(resolved, rel)])
                    await asyncio.to_thread(shutil.rmtree, resolved)
                    audit_event(ctx, ip, "POST", "/v1/files/delete", 200, {"path": rel, "deleted_type": "dir_recursive"})
                    return JSONResponse({"ok": True, "path": rel, "deleted_type": "dir_recursive", "checkpoint_id": cp_id})
                if not allow_empty_dir:
                    return _error_json(
                        ctx,
                        400,
                        "Path is a directory; pass allow_empty_dir:true for empty directories or recursive:true to delete recursively",
                        hint="Specify allow_empty_dir:true for empty directories or recursive:true for non-empty directories.",
                    )
                has_children = await asyncio.to_thread(lambda: any(resolved.iterdir()))
                if has_children:
                    return _error_json(
                        ctx,
                        400,
                        "Directory is not empty; pass recursive:true to delete a non-empty directory",
                        hint="Pass recursive:true (blocks sensitive subtrees/symlinks) or remove child files explicitly first.",
                    )
                cp_id = await asyncio.to_thread(_safe_create_checkpoint, ctx, "files_delete", [(resolved, rel)])
                await asyncio.to_thread(resolved.rmdir)
                audit_event(ctx, ip, "POST", "/v1/files/delete", 200, {"path": rel, "deleted_type": "dir"})
                return JSONResponse({"ok": True, "path": rel, "deleted_type": "dir", "checkpoint_id": cp_id})
            if not resolved.is_file():
                return _error_json(ctx, 400, "Target path is not a regular file")
            cp_id = await asyncio.to_thread(_safe_create_checkpoint, ctx, "files_delete", [(resolved, rel)])
            await asyncio.to_thread(resolved.unlink)
            audit_event(ctx, ip, "POST", "/v1/files/delete", 200, {"path": rel, "deleted_type": "file"})
            return JSONResponse({"ok": True, "path": rel, "deleted_type": "file", "checkpoint_id": cp_id})
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/files/delete", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check target path is deletable inside WORKSPACE_ROOT."))
        except FileNotFoundError as e:
            return _error_json(ctx, 404, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_shell(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/shell")
        if w_err is not None:
            return w_err
        if not ctx.runtime.is_allow_shell():
            audit_event(ctx, ip, "POST", "/v1/shell", 403, {"reason": "shell_disabled"})
            return _error_json(
                ctx,
                403,
                "Shell execution is disabled (requires Power mode / TASK_GATEWAY_ALLOW_SHELL=1)",
                hint="Switch to Power mode in /ui or set TASK_GATEWAY_SECURITY_PROFILE=power in gateway.env.",
            )
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            command = body.get("command")
            if not isinstance(command, str) or not command.strip():
                return _error_json(ctx, 400, "'command' must be a non-empty string")
            if _is_pure_sleep_command(command):
                active_jobs, active_procs = await asyncio.to_thread(_get_active_wait_targets, ctx)
                sanitized_sleep = _sanitize_args_for_audit(ctx, [command])
                audit_event(
                    ctx,
                    ip,
                    "POST",
                    "/v1/shell",
                    400,
                    {"reason": "sleep_rejected", "cmd": sanitized_sleep, "command": sanitized_sleep[0]},
                )
                return JSONResponse(
                    {
                        "ok": False,
                        "code": "sleep_rejected",
                        "error": "Pure sleep commands in shell_exec are rejected to avoid wasting roundtrips.",
                        "active_jobs": active_jobs,
                        "active_procs": active_procs,
                        "hint": "Use job_status(job_id=..., wait_sec=25), job_submit(..., wait_sec=25), or proc_manage(action='read', proc_id=..., wait_sec=25, wait_pattern='...') instead of sleeping.",
                    },
                    status_code=400,
                )
            timeout_sec = max(1, min(ctx.max_sync_timeout, int(body.get("timeout_sec", 20))))
            cwd_resolved, rel_cwd, base_root, root_prefix = resolve_workspace_path_with_root(
                ctx, str(body.get("cwd", ".")), must_exist=True, reject_links=True
            )
            if not cwd_resolved.is_dir():
                return _error_json(ctx, 400, "cwd is not a directory")
            if root_prefix and _get_mount_mode(ctx, root_prefix) == "ro":
                raise GatewayPermissionError(
                    f"Mount {root_prefix} is read-only (:ro); shell execution is blocked there",
                    hint=f"Switch {root_prefix} to Read-Write (:rw) in /ui -> Workspace to run shell commands inside it.",
                )
            argv = _build_shell_argv(ctx, command)

            t0 = time.monotonic()
            async with ctx.get_sync_semaphore():
                rc, out_b, err_b = await asyncio.to_thread(
                    _run_sync_proc,
                    argv,
                    cwd_resolved,
                    _safe_subprocess_env(ctx, for_internal_tool=False, base_root=base_root),
                    timeout_sec,
                    max_buf_bytes=ctx.max_sync_proc_buf_bytes,
                )
            elapsed = round(time.monotonic() - t0, 2)
            out_s, tr1 = _format_proc_output(ctx, out_b)
            err_s, tr2 = _format_proc_output(ctx, err_b)
            sanitized_cmd = _sanitize_args_for_audit(ctx, [command])
            audit_event(
                ctx,
                ip,
                "POST",
                "/v1/shell",
                200,
                {
                    "cwd": rel_cwd,
                    "cmd": sanitized_cmd,
                    "command": sanitized_cmd[0] if sanitized_cmd else "",
                    "rc": rc,
                    "elapsed_s": elapsed,
                },
            )
            return JSONResponse(
                {
                    "ok": rc == 0,
                    "cwd": rel_cwd,
                    "exit_code": rc,
                    "elapsed_sec": elapsed,
                    "truncated": bool(tr1 or tr2),
                    "stdout": out_s,
                    "stderr": err_s,
                }
            )
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except subprocess.TimeoutExpired as exc:
            return _timeout_partial_json(
                ctx,
                "Sync shell command timed out; use POST /jobs with tool='shell' for long tasks",
                "Submit long-running shell commands (<=600s) to POST /jobs with tool='shell' and args=['<command>'], or use proc_manage for persistent processes.",
                exc,
            )
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/shell", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check cwd stays inside WORKSPACE_ROOT."))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    def _desktop_open_file_validator(raw_path: str) -> Path:
        resolved, _, _, _ = resolve_workspace_path_with_root(
            ctx, raw_path, for_write=False, must_exist=True, reject_links=True
        )
        return resolved

    async def handle_desktop_handoff(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/desktop/handoff")
        if w_err is not None:
            return w_err
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            action = str(body.get("action", "") or "").strip().lower()
            payload = body.get("payload") if isinstance(body.get("payload"), dict) else body
            res = await asyncio.to_thread(
                desktop_bridge.execute_desktop_handoff,
                action,
                payload,
                allow_desktop_handoff=ctx.runtime.is_allow_desktop_handoff(),
                allow_clipboard_read=ctx.runtime.is_allow_clipboard_read(),
                path_validator=_desktop_open_file_validator,
                redact_fn=ctx.redact,
            )
            audit_detail: dict[str, Any] = {"action": action}
            if action == "open_url":
                audit_detail["url"] = ctx.redact(str(res.get("url", "")))[:160]
            elif action == "open_file":
                audit_detail["path"] = str(res.get("path", ""))[:160]
            elif action == "clipboard_write":
                audit_detail["bytes"] = int(res.get("bytes", 0))
            elif action == "clipboard_read":
                audit_detail["chars"] = int(res.get("chars", 0))
            audit_event(ctx, ip, "POST", "/v1/desktop/handoff", 200, audit_detail)
            return JSONResponse(res)
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except desktop_bridge.DesktopRateLimitError as e:
            audit_event(ctx, ip, "POST", "/v1/desktop/handoff", 429, {"error": str(e)})
            return _error_json(ctx, 429, str(e), headers={"Retry-After": "12"})
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/desktop/handoff", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Enable Desktop Handoff in /ui or TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF=1."))
        except FileNotFoundError as e:
            return _error_json(ctx, 404, str(e))
        except ValueError as e:
            return _error_json(ctx, 400, str(e))
        except RuntimeError as e:
            return _error_json(ctx, 503, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_exec(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            tool = str(body.get("tool", "")).strip()
            args = body.get("args") or []
            if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
                return _error_json(ctx, 400, "args must be a list of strings")
            is_ro_call = _is_tool_call_readonly(tool, args)
            if not is_ro_call:
                w_err = _check_write_allowed(ctx, ip, "POST", "/v1/exec")
                if w_err is not None:
                    return w_err
            timeout_sec = max(1, min(ctx.max_sync_timeout, int(body.get("timeout_sec", 20))))
            cwd_resolved, _rel_cwd, base_root, root_prefix = resolve_workspace_path_with_root(
                ctx, str(body.get("cwd", ".")), must_exist=True
            )
            if not cwd_resolved.is_dir():
                return _error_json(ctx, 400, "cwd is not a directory")
            if not is_ro_call and root_prefix and _get_mount_mode(ctx, root_prefix) == "ro":
                raise GatewayPermissionError(
                    f"Mount {root_prefix} is read-only (:ro); mutating tool '{tool}' is blocked there",
                    hint=f"Switch {root_prefix} to Read-Write (:rw) in /ui -> Workspace to run '{tool}' inside it.",
                )
            argv, effective_cwd, effective_root = _build_allowlisted_argv(
                ctx, tool, args, cwd_resolved, base_root=base_root, root_prefix=root_prefix
            )
            rel_eff = _format_display_rel(ctx, effective_cwd)

            t0 = time.monotonic()
            async with ctx.get_sync_semaphore():
                rc, out_b, err_b = await asyncio.to_thread(
                    _run_sync_proc,
                    argv,
                    effective_cwd,
                    _safe_subprocess_env(ctx, for_internal_tool=tool in ("session_sync", "wt"), base_root=effective_root),
                    timeout_sec,
                    max_buf_bytes=ctx.max_sync_proc_buf_bytes,
                )
            elapsed = round(time.monotonic() - t0, 2)
            out_s, tr1 = _format_proc_output(ctx, out_b)
            err_s, tr2 = _format_proc_output(ctx, err_b)
            compact_flag = _parse_bool_flag(body.get("compact"), False)
            exec_resp: dict[str, Any] = {
                "ok": rc == 0,
                "tool": tool,
                "cwd": rel_eff,
                "exit_code": rc,
                "elapsed_sec": elapsed,
                "truncated": bool(tr1 or tr2),
                "stdout": out_s,
                "stderr": err_s,
            }
            if compact_flag:
                max_c = max(300, min(16000, int(body.get("max_compact_chars", MAX_COMPACT_OUTPUT_CHARS) or MAX_COMPACT_OUTPUT_CHARS)))
                comp = compact_command_output(out_s, err_s, tool=tool, exit_code=rc, max_chars=max_c)
                exec_resp["stdout"] = comp["summary"]
                exec_resp["stderr"] = ""
                exec_resp["compacted"] = comp["compacted"]
                exec_resp["framework"] = comp["framework"]
                exec_resp["saved_pct"] = comp["saved_pct"]
                exec_resp["original_chars"] = comp["original_chars"]
            audit_event(
                ctx,
                ip,
                "POST",
                "/v1/exec",
                200,
                {"tool": tool, "cwd": rel_eff, "args": _sanitize_args_for_audit(ctx, args), "rc": rc, "elapsed_s": elapsed},
            )
            return JSONResponse(exec_resp)
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except subprocess.TimeoutExpired as exc:
            return _timeout_partial_json(
                ctx,
                "Sync command timed out; use POST /jobs for long tasks",
                "Submit long-running tests/builds to POST /jobs and poll GET /jobs/{job_id}.",
                exc,
            )
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/exec", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check GET /v1/spec for allowed tools and flags."))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_jobs_create(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            tool = str(body.get("tool", "")).strip()
            args = body.get("args") or []
            if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
                return _error_json(ctx, 400, "args must be a list of strings")
            is_ro_call = _is_tool_call_readonly(tool, args)
            if not is_ro_call:
                w_err = _check_write_allowed(ctx, ip, "POST", "/jobs")
                if w_err is not None:
                    return w_err
            timeout_sec = max(5, min(ctx.max_job_timeout, int(body.get("timeout_sec", 300))))
            raw_wait = body.get("wait_sec", 0)
            try:
                wait_sec = float(raw_wait) if raw_wait is not None else 0.0
            except (TypeError, ValueError):
                return _error_json(ctx, 400, "Invalid 'wait_sec' (must be a number 0..25)")
            if wait_sec != wait_sec or wait_sec < 0.0:
                return _error_json(ctx, 400, "Invalid 'wait_sec' (must be a number 0..25)")
            wait_sec = min(25.0, wait_sec)
            cwd_resolved, _, base_root, root_prefix = resolve_workspace_path_with_root(
                ctx, str(body.get("cwd", ".")), must_exist=True
            )
            if not cwd_resolved.is_dir():
                return _error_json(ctx, 400, "cwd is not a directory")
            if not is_ro_call and root_prefix and _get_mount_mode(ctx, root_prefix) == "ro":
                raise GatewayPermissionError(
                    f"Mount {root_prefix} is read-only (:ro); mutating job '{tool}' is blocked there",
                    hint=f"Switch {root_prefix} to Read-Write (:rw) in /ui -> Workspace to run '{tool}' inside it.",
                )
            argv, effective_cwd, effective_root = _build_allowlisted_argv(
                ctx, tool, args, cwd_resolved, base_root=base_root, root_prefix=root_prefix
            )
            rel_eff = _format_display_rel(ctx, effective_cwd)

            q_row = await asyncio.to_thread(
                _db_exec,
                ctx,
                "SELECT COUNT(*) AS cnt FROM jobs WHERE status = 'queued'",
                (),
                fetchone=True,
            )
            if q_row and int(q_row["cnt"]) >= ctx.max_queued_jobs:
                return _error_json(
                    ctx,
                    429,
                    f"Too many queued jobs (max {ctx.max_queued_jobs})",
                    hint="Wait for running jobs to finish or cancel unneeded jobs via POST /jobs/{job_id}/cancel.",
                    headers={"Retry-After": "5"},
                )

            job_id = f"job_{time.strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(4)}"
            redacted_args = [ctx.redact(a) for a in args]
            await asyncio.to_thread(
                _db_exec,
                ctx,
                "INSERT INTO jobs (job_id, tool, args_json, cwd, status, created_at, timeout_sec) VALUES (?,?,?,?,?,?,?)",
                (job_id, tool, json.dumps(redacted_args, ensure_ascii=False), rel_eff, "queued", time.time(), timeout_sec),
            )
            _get_or_create_job_event(ctx, job_id)
            await asyncio.to_thread(_prune_old_jobs, ctx)
            threading.Thread(
                target=_run_job_worker,
                args=(ctx, job_id, tool, argv, effective_cwd, timeout_sec, effective_root),
                daemon=True,
            ).start()
            audit_event(
                ctx,
                ip,
                "POST",
                "/jobs",
                202,
                {"job_id": job_id, "tool": tool, "cwd": rel_eff, "args": _sanitize_args_for_audit(ctx, args)},
            )
            next_hint = f"Use job_status(job_id='{job_id}', wait_sec=25) to wait for completion (returns early when done); do not sleep in shell_exec."
            if wait_sec > 0.0:
                disc_req = request.scope.get("_orig_request") or request
                await _wait_for_job_done(ctx, job_id, wait_sec, disc_req)
                row = await asyncio.to_thread(_db_exec, ctx, "SELECT * FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
                if row:
                    raw_jargs = json.loads(row.pop("args_json", "[]"))
                    row["args"] = [ctx.redact(str(a)) for a in raw_jargs] if isinstance(raw_jargs, list) else []
                    if row.get("error"):
                        row["error"] = ctx.redact(str(row["error"]))
                    row["truncated"] = bool(row["truncated"])
                    row["running_live"] = row["status"] == "running"
                    out_s_val = row.get("stdout") if isinstance(row.get("stdout"), str) else ""
                    err_s_val = row.get("stderr") if isinstance(row.get("stderr"), str) else ""
                    row["stdout_total_len"] = len(out_s_val)
                    row["stderr_total_len"] = len(err_s_val)
                    row["stdout_next_offset"] = len(out_s_val)
                    row["stderr_next_offset"] = len(err_s_val)
                    if row.get("started_at"):
                        row["elapsed_sec"] = round((row["finished_at"] or time.time()) - row["started_at"], 2)
                    done = row["status"] not in ("queued", "running")
                    if done and _parse_bool_flag(body.get("compact"), False):
                        max_c = max(300, min(16000, int(body.get("max_compact_chars", MAX_COMPACT_OUTPUT_CHARS) or MAX_COMPACT_OUTPUT_CHARS)))
                        comp = compact_command_output(
                            out_s_val,
                            err_s_val,
                            tool=str(row.get("tool") or tool),
                            exit_code=int(row.get("exit_code") if row.get("exit_code") is not None else 0),
                            max_chars=max_c,
                        )
                        row["stdout"] = comp["summary"]
                        row["stderr"] = ""
                        row["compacted"] = comp["compacted"]
                        row["framework"] = comp["framework"]
                        row["saved_pct"] = comp["saved_pct"]
                        row["original_chars"] = comp["original_chars"]
                    resp_payload: dict[str, Any] = {
                        "ok": True,
                        "job_id": job_id,
                        "status": row["status"],
                        "poll_url": f"/jobs/{job_id}",
                        "job": row,
                    }
                    if not done:
                        resp_payload["hint"] = next_hint
                    return JSONResponse(resp_payload, status_code=200 if done else 202)
            return JSONResponse(
                {"ok": True, "job_id": job_id, "status": "queued", "poll_url": f"/jobs/{job_id}", "hint": next_hint},
                status_code=202,
            )
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/jobs", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check GET /v1/spec for allowed tools and flags."))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_jobs_list(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        try:
            limit = max(1, min(100, int(request.query_params.get("limit", "20"))))
        except ValueError:
            return _error_json(ctx, 400, "Invalid 'limit' query parameter (must be an integer 1..100)")
        rows = await asyncio.to_thread(
            _db_exec,
            ctx,
            "SELECT job_id, tool, cwd, status, exit_code, created_at, started_at, finished_at, error FROM jobs ORDER BY created_at DESC LIMIT ?",
            (limit,),
            fetchall=True,
        )
        for r in rows:
            if r.get("error"):
                r["error"] = ctx.redact(str(r["error"]))
        return JSONResponse({"ok": True, "count": len(rows), "jobs": rows})

    async def handle_jobs_get(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        job_id = request.path_params["job_id"]
        wait_raw = request.query_params.get("wait_sec", "").strip()
        wait_sec = 0.0
        if wait_raw:
            try:
                wait_sec = float(wait_raw)
            except ValueError:
                return _error_json(ctx, 400, "Invalid 'wait_sec' query parameter (must be a number 0..25)")
            if wait_sec != wait_sec or wait_sec < 0.0:
                return _error_json(ctx, 400, "Invalid 'wait_sec' query parameter (must be a number 0..25)")
            wait_sec = min(25.0, wait_sec)

        stdout_offset: int | None = None
        stderr_offset: int | None = None
        out_off_raw = request.query_params.get("stdout_offset", "").strip()
        if out_off_raw:
            try:
                stdout_offset = int(out_off_raw)
                if stdout_offset < 0:
                    raise ValueError()
            except ValueError:
                return _error_json(ctx, 400, "Invalid 'stdout_offset' query parameter (must be a non-negative integer)")
        err_off_raw = request.query_params.get("stderr_offset", "").strip()
        if err_off_raw:
            try:
                stderr_offset = int(err_off_raw)
                if stderr_offset < 0:
                    raise ValueError()
            except ValueError:
                return _error_json(ctx, 400, "Invalid 'stderr_offset' query parameter (must be a non-negative integer)")

        row = await asyncio.to_thread(_db_exec, ctx, "SELECT * FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
        if not row:
            return _error_json(ctx, 404, f"Unknown job_id: {job_id}")
        if wait_sec > 0.0 and row["status"] in ("queued", "running"):
            disc_req = request.scope.get("_orig_request") or request
            await _wait_for_job_done(ctx, job_id, wait_sec, disc_req)
            row = await asyncio.to_thread(_db_exec, ctx, "SELECT * FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
            if not row:
                return _error_json(ctx, 404, f"Unknown job_id: {job_id}")
        raw_args = json.loads(row.pop("args_json", "[]"))
        row["args"] = [ctx.redact(str(a)) for a in raw_args] if isinstance(raw_args, list) else []
        if row.get("error"):
            row["error"] = ctx.redact(str(row["error"]))
        row["truncated"] = bool(row["truncated"])
        row["running_live"] = row["status"] == "running"

        full_stdout = row.get("stdout") if isinstance(row.get("stdout"), str) else ""
        full_stderr = row.get("stderr") if isinstance(row.get("stderr"), str) else ""
        out_total = len(full_stdout)
        err_total = len(full_stderr)
        if stdout_offset is not None:
            row["stdout"] = full_stdout[min(stdout_offset, out_total) :]
        if stderr_offset is not None:
            row["stderr"] = full_stderr[min(stderr_offset, err_total) :]

        tail_raw = request.query_params.get("tail_chars", "").strip()
        if tail_raw:
            try:
                tail_n = max(100, min(ctx.max_output_chars, int(tail_raw)))
                if isinstance(row.get("stdout"), str) and len(row["stdout"]) > tail_n:
                    row["stdout"] = row["stdout"][-tail_n:]
                    row["truncated"] = True
                if isinstance(row.get("stderr"), str) and len(row["stderr"]) > tail_n:
                    row["stderr"] = row["stderr"][-tail_n:]
                    row["truncated"] = True
            except ValueError:
                pass
        row["stdout_total_len"] = out_total
        row["stderr_total_len"] = err_total
        row["stdout_next_offset"] = out_total
        row["stderr_next_offset"] = err_total
        if row["started_at"]:
            row["elapsed_sec"] = round((row["finished_at"] or time.time()) - row["started_at"], 2)
        compact_q = _parse_bool_flag(request.query_params.get("compact"), False)
        if compact_q and row["status"] not in ("queued", "running") and stdout_offset is None and stderr_offset is None:
            max_c_raw = request.query_params.get("max_compact_chars", "").strip()
            try:
                max_c = max(300, min(16000, int(max_c_raw))) if max_c_raw else MAX_COMPACT_OUTPUT_CHARS
            except ValueError:
                max_c = MAX_COMPACT_OUTPUT_CHARS
            comp = compact_command_output(
                str(row.get("stdout") or ""),
                str(row.get("stderr") or ""),
                tool=str(row.get("tool") or ""),
                exit_code=int(row.get("exit_code") if row.get("exit_code") is not None else 0),
                max_chars=max_c,
            )
            row["stdout"] = comp["summary"]
            row["stderr"] = ""
            row["compacted"] = comp["compacted"]
            row["framework"] = comp["framework"]
            row["saved_pct"] = comp["saved_pct"]
            row["original_chars"] = comp["original_chars"]
        return JSONResponse({"ok": True, "job": row})

    async def handle_jobs_cancel(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", f"/jobs/{request.path_params['job_id']}/cancel")
        if w_err is not None:
            return w_err
        res = await _cancel_job_by_id(ctx, request.path_params["job_id"], ip)
        if not res.get("ok"):
            return _error_json(ctx, 404, str(res.get("error", "Unknown job_id")))
        return JSONResponse(res)

    async def _check_proc_power_gate(ip: str, method: str, endpoint: str, *, mutating: bool) -> JSONResponse | None:
        if mutating:
            w_err = _check_write_allowed(ctx, ip, method, endpoint)
            if w_err is not None:
                return w_err
        if ctx.runtime.is_read_only() or not ctx.runtime.is_allow_shell():
            audit_event(ctx, ip, method, endpoint, 403, {"reason": "procs_disabled"})
            return _error_json(
                ctx,
                403,
                "Persistent process management is disabled (requires Power mode / TASK_GATEWAY_ALLOW_SHELL=1)",
                hint="Switch to Power mode in /ui or set TASK_GATEWAY_SECURITY_PROFILE=power in gateway.env.",
            )
        return None

    async def _do_procs_start(ip: str, endpoint: str, body: dict[str, Any]) -> JSONResponse:
        gate = await _check_proc_power_gate(ip, "POST", endpoint, mutating=True)
        if gate is not None:
            return gate
        command = body.get("command")
        if not isinstance(command, str) or not command.strip():
            return _error_json(ctx, 400, "'command' must be a non-empty string")
        cwd_resolved, rel_cwd, base_root, root_prefix = resolve_workspace_path_with_root(
            ctx, str(body.get("cwd", ".")), must_exist=True, reject_links=True
        )
        if not cwd_resolved.is_dir():
            return _error_json(ctx, 400, "cwd is not a directory")
        if root_prefix and _get_mount_mode(ctx, root_prefix) == "ro":
            raise GatewayPermissionError(
                f"Mount {root_prefix} is read-only (:ro); starting persistent processes is blocked there",
                hint=f"Switch {root_prefix} to Read-Write (:rw) in /ui -> Workspace to run processes inside it.",
            )
        wait_port = int(body.get("wait_port", 0) or 0)
        if wait_port == ctx.bind_port:
            return _error_json(ctx, 403, f"Refusing wait_port on gateway control port ({ctx.bind_port})")
        argv = _build_shell_argv(ctx, command, interactive_stdin=True)
        res = await asyncio.to_thread(
            ctx.procs.start,
            argv,
            cwd_resolved,
            rel_cwd,
            label=str(body.get("label", "") or ""),
            ready_pattern=str(body.get("ready_pattern", "") or ""),
            wait_port=wait_port,
            wait_timeout_sec=float(body.get("wait_timeout_sec", 0.0) or 0.0),
            base_root=base_root,
        )
        audit_event(
            ctx,
            ip,
            "POST",
            endpoint,
            200,
            {"proc_id": res.get("proc_id"), "cwd": rel_cwd, "cmd": _sanitize_args_for_audit(ctx, [command])},
        )
        return JSONResponse(res)

    async def _do_procs_read(ip: str, endpoint: str, body: dict[str, Any]) -> JSONResponse:
        gate = await _check_proc_power_gate(ip, "POST", endpoint, mutating=False)
        if gate is not None:
            return gate
        proc_id = str(body.get("proc_id", "")).strip()
        if not proc_id:
            return _error_json(ctx, 400, "'proc_id' is required")
        cursor = max(0, int(body.get("cursor", 0) or 0))
        max_chars = max(100, min(64000, int(body.get("max_chars", 16000) or 16000)))
        wait_sec = max(0.0, min(25.0, float(body.get("wait_sec", 0.0) or 0.0)))
        wait_pattern = str(body.get("wait_pattern", "") or "")
        res = await asyncio.to_thread(
            ctx.procs.read,
            proc_id,
            cursor=cursor,
            max_chars=max_chars,
            wait_sec=wait_sec,
            wait_pattern=wait_pattern,
        )
        return JSONResponse(res)

    async def _do_procs_write(ip: str, endpoint: str, body: dict[str, Any]) -> JSONResponse:
        gate = await _check_proc_power_gate(ip, "POST", endpoint, mutating=True)
        if gate is not None:
            return gate
        proc_id = str(body.get("proc_id", "")).strip()
        if not proc_id:
            return _error_json(ctx, 400, "'proc_id' is required")
        text = str(body.get("input") if "input" in body else body.get("data", ""))
        send_ctrl_c = bool(body.get("send_ctrl_c", False))
        wait_sec = max(0.0, min(15.0, float(body.get("wait_sec", 0.0) or 0.0)))
        wait_pattern = str(body.get("wait_pattern", "") or "")
        max_chars = max(100, min(64000, int(body.get("max_chars", 16000) or 16000)))
        res = await asyncio.to_thread(
            ctx.procs.write,
            proc_id,
            text,
            send_ctrl_c=send_ctrl_c,
            wait_sec=wait_sec,
            wait_pattern=wait_pattern,
            max_chars=max_chars,
        )
        audit_event(ctx, ip, "POST", endpoint, 200, {"proc_id": proc_id, "ctrl_c": send_ctrl_c, "bytes": res.get("bytes_written", 0)})
        return JSONResponse(res)

    async def _do_procs_list(ip: str, endpoint: str) -> JSONResponse:
        gate = await _check_proc_power_gate(ip, "GET", endpoint, mutating=False)
        if gate is not None:
            return gate
        items = await asyncio.to_thread(ctx.procs.list_procs)
        return JSONResponse({"ok": True, "count": len(items), "procs": items})

    async def _do_procs_stop(ip: str, endpoint: str, body: dict[str, Any]) -> JSONResponse:
        gate = await _check_proc_power_gate(ip, "POST", endpoint, mutating=True)
        if gate is not None:
            return gate
        proc_id = str(body.get("proc_id", "")).strip()
        if not proc_id:
            return _error_json(ctx, 400, "'proc_id' is required")
        res = await asyncio.to_thread(ctx.procs.stop, proc_id)
        audit_event(ctx, ip, "POST", endpoint, 200, {"proc_id": proc_id})
        return JSONResponse(res)

    async def handle_procs_start(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            return await _do_procs_start(ip, "/v1/procs/start", body)
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e))
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/procs/start", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", ""))
        except RuntimeError as e:
            return _error_json(ctx, 429 if "maximum" in str(e).lower() else 400, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_procs_read(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            pp_id = (request.path_params.get("proc_id") or "").strip()
            if pp_id and not str(body.get("proc_id", "")).strip():
                body = {**body, "proc_id": pp_id}
            return await _do_procs_read(ip, "/v1/procs/read", body)
        except KeyError as e:
            return _error_json(ctx, 404, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_procs_write(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            pp_id = (request.path_params.get("proc_id") or "").strip()
            if pp_id and not str(body.get("proc_id", "")).strip():
                body = {**body, "proc_id": pp_id}
            return await _do_procs_write(ip, "/v1/procs/write", body)
        except KeyError as e:
            return _error_json(ctx, 404, str(e))
        except RuntimeError as e:
            return _error_json(ctx, 409, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_procs_list(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        return await _do_procs_list(_client_ip(ctx, request), "/v1/procs/list")

    async def handle_procs_stop(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            return await _do_procs_stop(ip, "/v1/procs/stop", body)
        except KeyError as e:
            return _error_json(ctx, 404, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_procs_manage(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            action = str(body.get("action", "")).strip().lower()
            if action == "start":
                return await _do_procs_start(ip, "/v1/procs/start", body)
            if action == "read":
                return await _do_procs_read(ip, "/v1/procs/read", body)
            if action == "write":
                return await _do_procs_write(ip, "/v1/procs/write", body)
            if action == "list":
                return await _do_procs_list(ip, "/v1/procs/list")
            if action == "stop":
                return await _do_procs_stop(ip, "/v1/procs/stop", body)
            return _error_json(ctx, 400, f"Invalid proc_manage action: {action!r} (expected start, read, write, list, or stop)")
        except KeyError as e:
            return _error_json(ctx, 404, str(e))
        except PermissionError as e:
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", ""))
        except RuntimeError as e:
            msg = str(e)
            return _error_json(ctx, 429 if "maximum" in msg.lower() else 409, msg)
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_checkpoints_list(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        try:
            limit = max(1, min(200, int(request.query_params.get("limit", "30"))))
        except ValueError:
            return _error_json(ctx, 400, "Invalid 'limit' query parameter")
        cps = await asyncio.to_thread(ctx.checkpoints.list_checkpoints, limit)
        return JSONResponse({"ok": True, "count": len(cps), "checkpoints": cps})

    async def handle_checkpoints_diff(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        cp_id = (request.path_params.get("cp_id") or "").strip()
        try:
            res = await asyncio.to_thread(ctx.checkpoints.diff_checkpoint, cp_id)
            return JSONResponse(res)
        except FileNotFoundError as e:
            return _error_json(ctx, 404, str(e))
        except PermissionError as e:
            return _error_json(ctx, 403, str(e))
        except ValueError as e:
            return _error_json(ctx, 400, str(e))

    async def handle_checkpoints_restore(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        cp_id = (request.path_params.get("cp_id") or "").strip()
        w_err = _check_write_allowed(ctx, ip, "POST", f"/v1/checkpoints/{cp_id}/restore")
        if w_err is not None:
            return w_err
        try:
            res = await asyncio.to_thread(ctx.checkpoints.restore_checkpoint, cp_id)
            audit_event(ctx, ip, "POST", f"/v1/checkpoints/{cp_id}/restore", 200, {"cp_id": cp_id})
            return JSONResponse(res)
        except FileNotFoundError as e:
            return _error_json(ctx, 404, str(e))
        except PermissionError as e:
            audit_event(ctx, ip, "POST", f"/v1/checkpoints/{cp_id}/restore", 403, {"cp_id": cp_id, "error": str(e)})
            return _error_json(ctx, 403, str(e))
        except ValueError as e:
            return _error_json(ctx, 400, str(e))

    routes = [
        Route("/health", handle_health, methods=["GET"]),
        Route("/v1/spec", handle_spec, methods=["GET"]),
        Route("/v1/files/list", handle_files_list, methods=["GET"]),
        Route("/v1/files/glob", handle_files_glob, methods=["POST"]),
        Route("/v1/files/search", handle_files_search, methods=["POST"]),
        Route("/v1/files/search_batch", handle_files_search_batch, methods=["POST"]),
        Route("/v1/files/outline", handle_files_outline, methods=["POST"]),
        Route("/v1/files/read", handle_files_read, methods=["POST"]),
        Route("/v1/files/read_batch", handle_files_read_batch, methods=["POST"]),
        Route("/v1/files/read_image", handle_files_read_image, methods=["POST"]),
        Route("/v1/files/patch", handle_files_patch, methods=["POST"]),
        Route("/v1/files/patch_multi", handle_files_patch_multi, methods=["POST"]),
        Route("/v1/files/write", handle_files_write, methods=["POST"]),
        Route("/v1/files/move", handle_files_move, methods=["POST"]),
        Route("/v1/files/delete", handle_files_delete, methods=["POST"]),
        Route("/v1/net/local_http", handle_local_http, methods=["POST"]),
        Route("/v1/desktop/handoff", handle_desktop_handoff, methods=["POST"]),
        Route("/v1/shell", handle_shell, methods=["POST"]),
        Route("/v1/exec", handle_exec, methods=["POST"]),
        Route("/v1/procs/start", handle_procs_start, methods=["POST"]),
        Route("/v1/procs/read", handle_procs_read, methods=["POST"]),
        Route("/v1/procs/{proc_id}/read", handle_procs_read, methods=["POST"]),
        Route("/v1/procs/write", handle_procs_write, methods=["POST"]),
        Route("/v1/procs/{proc_id}/write", handle_procs_write, methods=["POST"]),
        Route("/v1/procs/list", handle_procs_list, methods=["GET"]),
        Route("/v1/procs/stop", handle_procs_stop, methods=["POST"]),
        Route("/v1/checkpoints", handle_checkpoints_list, methods=["GET"]),
        Route("/v1/checkpoints/{cp_id}/diff", handle_checkpoints_diff, methods=["GET", "POST"]),
        Route("/v1/checkpoints/{cp_id}/restore", handle_checkpoints_restore, methods=["POST"]),
        Route("/jobs", handle_jobs_create, methods=["POST"]),
        Route("/jobs", handle_jobs_list, methods=["GET"]),
        Route("/jobs/{job_id}", handle_jobs_get, methods=["GET"]),
        Route("/jobs/{job_id}/cancel", handle_jobs_cancel, methods=["POST"]),
    ]

    mcp_handlers: dict[str, Any] = {
        "spec": handle_spec,
        "files_list": handle_files_list,
        "files_glob": handle_files_glob,
        "files_search": handle_files_search,
        "files_search_batch": handle_files_search_batch,
        "files_outline": handle_files_outline,
        "files_read": handle_files_read,
        "files_read_batch": handle_files_read_batch,
        "files_read_image": handle_files_read_image,
        "files_patch": handle_files_patch,
        "files_patch_multi": handle_files_patch_multi,
        "files_write": handle_files_write,
        "files_move": handle_files_move,
        "files_delete": handle_files_delete,
        "local_http": handle_local_http,
        "desktop_handoff": handle_desktop_handoff,
        "shell": handle_shell,
        "exec": handle_exec,
        "procs_manage": handle_procs_manage,
        "procs_start": handle_procs_start,
        "procs_read": handle_procs_read,
        "procs_write": handle_procs_write,
        "procs_list": handle_procs_list,
        "procs_stop": handle_procs_stop,
        "checkpoints_list": handle_checkpoints_list,
        "checkpoints_diff": handle_checkpoints_diff,
        "checkpoints_restore": handle_checkpoints_restore,
        "jobs_create": handle_jobs_create,
        "jobs_list": handle_jobs_list,
        "jobs_get": handle_jobs_get,
        "jobs_cancel": handle_jobs_cancel,
    }

    return routes, mcp_handlers
