#!/usr/bin/env python3
"""
Obsidian / Markdown LLM Wiki Retrospective Exporter & Collector (retro_export.py)

One-way projection from structured runtime state (`sessions.db`, `task_jobs.db`,
`task_gateway_audit.jsonl`, and Git logs) into a dedicated Markdown retrospectives
folder configured by `TASK_GATEWAY_RETRO_ROOT` (defaults to `~/.local-agent-gateway/retrospectives`).
"""

from __future__ import annotations

import argparse
import collections
import datetime
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import config as cfg  # noqa: E402

HOME_DIR = cfg.resolve_home()
STATE_DIR = HOME_DIR / "state"
LOG_DIR = HOME_DIR / "logs"
SESSIONS_DB = STATE_DIR / "sessions.db"
JOBS_DB = STATE_DIR / "task_jobs.db"
AUDIT_LOG = LOG_DIR / "task_gateway_audit.jsonl"

WORKSPACE_ROOT = cfg.get_workspace_root(HOME_DIR)
RETRO_ROOT = cfg.get_retro_root(HOME_DIR)
INDEX_FILENAME = "Retrospectives Index.md"
SUBDIRS = ("deep-dives", "periodic", "sessions")


def ensure_dirs() -> None:
    RETRO_ROOT.mkdir(parents=True, exist_ok=True)
    for sub in SUBDIRS:
        (RETRO_ROOT / sub).mkdir(parents=True, exist_ok=True)


def atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.tmp"
    clean = cfg.redact_secrets(content)
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(clean)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except Exception:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
        raise


def _sanitize_slug(text: str, max_len: int = 42) -> str:
    s = (text or "session").strip()
    s = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "-", s)
    s = re.sub(r"\s+", "-", s)
    s = re.sub(r"-{2,}", "-", s).strip("-._ ")
    if not s:
        s = "session"
    if len(s) > max_len:
        s = s[:max_len].rstrip("-._ ")
    return s or "session"


def _parse_frontmatter(md_text: str) -> dict[str, str]:
    meta: dict[str, str] = {}
    if not md_text.startswith("---"):
        return meta
    for ln in md_text.splitlines()[1:40]:
        if ln.strip() == "---":
            break
        if ":" in ln:
            k, v = ln.split(":", 1)
            meta[k.strip().lower()] = v.strip().strip('"').strip("'")
    return meta


def _extract_h1(md_text: str) -> str:
    for ln in md_text.splitlines():
        if ln.startswith("# "):
            return ln[2:].strip()
    return ""


def scan_checked_rule_candidates() -> list[dict[str, str]]:
    ensure_dirs()
    results: list[dict[str, str]] = []
    heading_re = re.compile(r"^##\s+.*(待沉淀规则|规则候选|Rule Candidates)", re.IGNORECASE)
    checked_re = re.compile(r"^\s*-\s*\[[xX]\]\s+(.+?)\s*$")

    for md_path in sorted(RETRO_ROOT.rglob("*.md")):
        if md_path.name == INDEX_FILENAME:
            continue
        rel = md_path.relative_to(RETRO_ROOT)
        if any(part.startswith(".") for part in rel.parts):
            continue
        try:
            lines = md_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        in_section = False
        for idx, ln in enumerate(lines, start=1):
            if ln.startswith("## "):
                in_section = bool(heading_re.match(ln))
                continue
            if not in_section:
                continue
            m = checked_re.match(ln)
            if m:
                text = m.group(1).strip()
                if "[已沉淀]" in text or "[promoted]" in text.lower():
                    continue
                link_target = rel.with_suffix("").as_posix()
                results.append(
                    {
                        "file": rel.as_posix(),
                        "line": str(idx),
                        "source_link": f"[[{link_target}|{md_path.stem}]]",
                        "text": cfg.redact_secrets(text),
                    }
                )
    return results


def rebuild_index() -> Path:
    ensure_dirs()
    groups: dict[str, list[dict[str, str]]] = {
        "deep-dives": [],
        "periodic": [],
        "sessions": [],
        "other": [],
    }

    for md_path in sorted(RETRO_ROOT.rglob("*.md")):
        if md_path.name == INDEX_FILENAME:
            continue
        rel = md_path.relative_to(RETRO_ROOT)
        if any(part.startswith(".") for part in rel.parts):
            continue
        top = rel.parts[0] if len(rel.parts) > 1 and rel.parts[0] in groups else "other"
        try:
            text = md_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        meta = _parse_frontmatter(text)
        title = meta.get("title") or _extract_h1(text) or md_path.stem
        date_str = meta.get("date") or datetime.datetime.fromtimestamp(md_path.stat().st_mtime).strftime("%Y-%m-%d")
        status = meta.get("status") or ""
        link_target = rel.with_suffix("").as_posix()
        groups[top].append(
            {
                "date": date_str,
                "title": title,
                "link": f"[[{link_target}|{title}]]",
                "stem": md_path.stem,
                "status": status,
                "rel": rel.as_posix(),
            }
        )

    for k in groups:
        groups[k].sort(key=lambda x: (x["date"], x["stem"]), reverse=True)

    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total = sum(len(v) for v in groups.values())
    checked_items = scan_checked_rule_candidates()

    lines: list[str] = [
        "---",
        "type: retro-index",
        f'updated: "{now_str}"',
        "tags: [retro, index, agent-retro]",
        "---",
        "",
        "# Retrospectives Index",
        "",
        "> Auto-maintained engineering retrospective index (generated atomically by `retro_export.py`).",
        f"> Updated: `{now_str}` | Total notes: `{total}` | Checked rule candidates: `{len(checked_items)}`",
        "",
    ]

    def _emit_section(heading: str, items: list[dict[str, str]]) -> None:
        lines.append(f"## {heading}")
        lines.append("")
        if not items:
            lines.append("- (none yet)")
        else:
            for it in items:
                st = f" `{it['status']}`" if it["status"] else ""
                lines.append(f"- `{it['date']}` {it['link']}{st}")
        lines.append("")

    _emit_section("Deep Dives", groups["deep-dives"])
    _emit_section("Periodic Retrospectives (Daily / Weekly)", groups["periodic"])
    _emit_section("Session Archives", groups["sessions"])
    if groups["other"]:
        _emit_section("Other Retrospectives", groups["other"])

    lines.extend(
        [
            "## Checked Rule Candidates",
            "",
            "> Tick `- [x]` under `## Rule Candidates` / `## 待沉淀规则 / Skill` in any note to queue it for promotion into `AGENTS.md` or Skills.",
            "",
        ]
    )
    if not checked_items:
        lines.append("- (none pending)")
    else:
        for item in checked_items:
            lines.append(f"- [{item['source_link']}] {item['text']}")
    lines.append("")

    index_path = RETRO_ROOT / INDEX_FILENAME
    atomic_write_text(index_path, "\n".join(lines))
    return index_path


def _git_quick_log(repo_dir: Path, since_days: int | None = None, max_commits: int = 8) -> list[str]:
    if not (repo_dir / ".git").exists():
        return []
    cmd = [
        "git",
        "-c",
        "core.quotepath=false",
        "-C",
        str(repo_dir),
        "log",
        f"-n{max_commits}",
        "--pretty=format:%h %ad %s",
        "--date=short",
    ]
    if since_days is not None:
        cmd.append(f"--since={since_days}.days.ago")
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=3,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode != 0:
            return []
        return [cfg.redact_secrets(ln.strip()) for ln in proc.stdout.splitlines() if ln.strip()]
    except Exception:
        return []


def export_session_retro(session_id: str, *, overwrite: bool = False) -> dict[str, Any]:
    ensure_dirs()
    if not SESSIONS_DB.exists():
        raise FileNotFoundError(f"sessions.db not found: {SESSIONS_DB}")

    conn = sqlite3.connect(str(SESSIONS_DB), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
        if row is None:
            raise RuntimeError(f"Session not found in sessions.db: {session_id}")
        events = [
            dict(r)
            for r in conn.execute(
                "SELECT event_type, actor, payload_json, created_at FROM session_events WHERE session_id = ? ORDER BY id ASC",
                (session_id,),
            ).fetchall()
        ]
        sess = dict(row)
    finally:
        conn.close()

    related_jobs: list[dict[str, Any]] = []
    if JOBS_DB.exists():
        try:
            start_ts = datetime.datetime.strptime(sess["created_at"][:19], "%Y-%m-%d %H:%M:%S").timestamp() - 300
            end_ts = datetime.datetime.strptime(sess["updated_at"][:19], "%Y-%m-%d %H:%M:%S").timestamp() + 300
            jconn = sqlite3.connect(str(JOBS_DB), timeout=5.0)
            jconn.row_factory = sqlite3.Row
            try:
                jrows = jconn.execute(
                    """
                    SELECT job_id, tool, args_json, cwd, status, exit_code, created_at, finished_at, error
                    FROM jobs WHERE created_at BETWEEN ? AND ? ORDER BY created_at ASC LIMIT 25
                    """,
                    (start_ts, end_ts),
                ).fetchall()
                related_jobs = [dict(r) for r in jrows]
            finally:
                jconn.close()
        except Exception:
            pass

    proj_dir_str = (sess.get("project_dir") or "").strip()
    proj_path = Path(proj_dir_str) if proj_dir_str else WORKSPACE_ROOT
    proj_name = proj_path.name or "workspace"
    git_commits = _git_quick_log(proj_path, max_commits=8) if proj_path.exists() else []

    date_part = (sess.get("updated_at") or datetime.datetime.now().strftime("%Y-%m-%d"))[:10]
    slug = _sanitize_slug(sess.get("objective") or sess.get("summary") or session_id)
    sid_short = session_id[-8:] if len(session_id) > 8 else session_id
    out_path = RETRO_ROOT / "sessions" / f"{date_part}_{slug}_{sid_short}.md"

    if out_path.exists() and not overwrite:
        return {
            "ok": True,
            "skipped": True,
            "session_id": session_id,
            "retro_path": str(out_path),
            "retro_rel": out_path.relative_to(RETRO_ROOT).as_posix(),
        }

    title = (sess.get("objective") or sess.get("summary") or session_id).strip()
    actors = sorted(
        {e.get("actor", "").strip() for e in events if e.get("actor", "").strip()}
        | {sess.get("last_actor", "").strip()}
        - {""}
    )
    actors_str = ", ".join(actors) if actors else "agent"

    lines: list[str] = [
        "---",
        "type: retro-session",
        f'title: "{title.replace(chr(34), chr(39))}"',
        f'date: "{date_part}"',
        f'session_id: "{session_id}"',
        f'status: "{sess.get("status", "completed")}"',
        f'project: "{proj_name}"',
        f'branch: "{(sess.get("branch") or "").replace(chr(34), chr(39))}"',
        f'actors: "{actors_str.replace(chr(34), chr(39))}"',
        "tags: [retro/session, agent-retro]",
        "---",
        "",
        f"# {title}",
        "",
        "## Overview",
        f"- **Session ID**: `{session_id}`",
        f"- **Status**: `{sess.get('status', 'completed')}`",
        f"- **Project**: `{proj_dir_str or '-'}`",
        f"- **Branch / Worktree**: `{sess.get('branch') or '-'}` / `{sess.get('worktree_path') or '-'}`",
        f"- **Window**: `{sess.get('created_at', '')}` -> `{sess.get('updated_at', '')}`",
        f"- **Actors**: {actors_str}",
        "",
        "## Outcome & Summary",
        cfg.redact_secrets(sess.get("summary") or "(no summary)"),
        "",
    ]

    if sess.get("findings") or sess.get("blockers"):
        lines.append("## Findings & Blockers")
        if sess.get("findings"):
            lines.append(f"- **Findings**: {cfg.redact_secrets(sess['findings'])}")
        if sess.get("blockers"):
            lines.append(f"- **Blockers**: {cfg.redact_secrets(sess['blockers'])}")
        lines.append("")

    if events:
        lines.append("## Timeline")
        for ev in events:
            et = ev.get("event_type", "")
            ac = ev.get("actor", "") or "-"
            ts = ev.get("created_at", "")
            try:
                pl = json.loads(ev.get("payload_json", "{}"))
                brief = pl.get("summary") or pl.get("objective") or pl.get("worktree_path") or ""
            except Exception:
                brief = ""
            brief_str = f" | {cfg.redact_secrets(str(brief))[:160]}" if brief else ""
            lines.append(f"- `{ts}` **{et}** ({ac}){brief_str}")
        lines.append("")

    if related_jobs:
        lines.append("## Related Async Jobs")
        lines.append("| job_id | tool | status | exit_code | error |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for j in related_jobs:
            err_s = cfg.redact_secrets(j.get("error") or "").replace("|", r"\|")[:80] or "-"
            lines.append(f"| `{j['job_id']}` | `{j['tool']}` | `{j['status']}` | `{j['exit_code']}` | {err_s} |")
        lines.append("")

    if git_commits:
        lines.append("## Recent Git Commits")
        for c in git_commits:
            lines.append(f"- `{c}`")
        lines.append("")

    lines.extend(
        [
            "## Rule Candidates",
            "- [ ] (Add reusable lessons here and tick `[x]` to promote into AGENTS.md or Skills)",
            "",
            "## Links",
            "- [[Retrospectives Index]]",
            f"- [[{proj_name}]]",
            f"- [[{date_part}]]",
            "",
        ]
    )

    atomic_write_text(out_path, "\n".join(lines))
    index_path = rebuild_index()
    return {
        "ok": True,
        "session_id": session_id,
        "retro_path": str(out_path),
        "retro_rel": out_path.relative_to(RETRO_ROOT).as_posix(),
        "index_path": str(index_path),
    }


def collect_retro_data(days: int = 7, limit: int = 30) -> dict[str, Any]:
    ensure_dirs()
    days = max(1, min(90, int(days)))
    limit = max(1, min(100, int(limit)))
    now_dt = datetime.datetime.now()
    since_dt = now_dt - datetime.timedelta(days=days)
    since_str = since_dt.strftime("%Y-%m-%d %H:%M:%S")
    since_epoch = since_dt.timestamp()
    iso_year, iso_week, _ = now_dt.isocalendar()

    sessions_list: list[dict[str, Any]] = []
    if SESSIONS_DB.exists():
        conn = sqlite3.connect(str(SESSIONS_DB), timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                """
                SELECT * FROM sessions
                WHERE updated_at >= ? OR status = 'active'
                ORDER BY updated_at DESC LIMIT ?
                """,
                (since_str, limit),
            ).fetchall()
            for r in rows:
                sessions_list.append(
                    {k: cfg.redact_secrets(str(r[k])) if isinstance(r[k], str) else r[k] for k in r.keys()}
                )
        finally:
            conn.close()

    jobs_summary: dict[str, Any] = {"total": 0, "by_status": {}, "recent_jobs": [], "failed_jobs": []}
    if JOBS_DB.exists():
        conn = sqlite3.connect(str(JOBS_DB), timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            jrows = conn.execute(
                """
                SELECT job_id, tool, args_json, cwd, status, exit_code, created_at, started_at, finished_at, error, stderr
                FROM jobs WHERE created_at >= ? ORDER BY created_at DESC LIMIT ?
                """,
                (since_epoch, limit),
            ).fetchall()
            counts: collections.Counter[str] = collections.Counter()
            for r in jrows:
                st = r["status"]
                counts[st] += 1
                item = {
                    "job_id": r["job_id"],
                    "tool": r["tool"],
                    "args": json.loads(r["args_json"] or "[]"),
                    "cwd": r["cwd"],
                    "status": st,
                    "exit_code": r["exit_code"],
                    "created_at": datetime.datetime.fromtimestamp(r["created_at"]).strftime("%Y-%m-%d %H:%M:%S"),
                    "error": cfg.redact_secrets(r["error"] or ""),
                }
                jobs_summary["recent_jobs"].append(item)
                if st in ("failed", "timed_out"):
                    fail_item = dict(item)
                    fail_item["stderr_tail"] = cfg.redact_secrets((r["stderr"] or "")[-400:])
                    jobs_summary["failed_jobs"].append(fail_item)
            jobs_summary["total"] = len(jrows)
            jobs_summary["by_status"] = dict(counts)
        finally:
            conn.close()

    audit_stats: dict[str, Any] = {"total_events": 0, "by_status": {}, "by_path": {}, "denied_events": []}
    if AUDIT_LOG.exists():
        st_cnt: collections.Counter[str] = collections.Counter()
        path_cnt: collections.Counter[str] = collections.Counter()
        since_utc = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        try:
            for ln in AUDIT_LOG.read_text(encoding="utf-8", errors="replace").splitlines()[-500:]:
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    ev = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                if ev.get("ts", "") < since_utc:
                    continue
                audit_stats["total_events"] += 1
                st_cnt[str(ev.get("status", ""))] += 1
                path_cnt[str(ev.get("path", ""))] += 1
                if ev.get("status", 200) in (401, 403, 429):
                    audit_stats["denied_events"].append(
                        {
                            "ts": ev.get("ts"),
                            "path": ev.get("path"),
                            "status": ev.get("status"),
                            "detail": cfg.redact_secrets(json.dumps(ev.get("detail") or {}, ensure_ascii=False))[:200],
                        }
                    )
        except OSError:
            pass
        audit_stats["by_status"] = dict(st_cnt)
        audit_stats["by_path"] = dict(path_cnt.most_common(15))
        audit_stats["denied_events"] = audit_stats["denied_events"][-15:]

    git_repos: list[dict[str, Any]] = []
    if WORKSPACE_ROOT.exists():
        scanned = 0
        candidates = [WORKSPACE_ROOT] + sorted(
            [p for p in WORKSPACE_ROOT.iterdir() if p.is_dir() and not p.name.startswith(".")],
            key=lambda p: p.name.lower(),
        )
        for cand in candidates:
            if scanned >= 25:
                break
            if not (cand / ".git").exists():
                continue
            scanned += 1
            commits = _git_quick_log(cand, since_days=days, max_commits=8)
            if commits:
                git_repos.append(
                    {
                        "repo": cand.name if cand != WORKSPACE_ROOT else ".",
                        "commit_count": len(commits),
                        "commits": commits,
                    }
                )

    existing_notes = sorted(
        [
            p.relative_to(RETRO_ROOT).as_posix()
            for p in RETRO_ROOT.rglob("*.md")
            if p.name != INDEX_FILENAME and not any(part.startswith(".") for part in p.relative_to(RETRO_ROOT).parts)
        ]
    )
    checked_rules = scan_checked_rule_candidates()

    return {
        "ok": True,
        "generated_at": now_dt.strftime("%Y-%m-%d %H:%M:%S"),
        "window_days": days,
        "window_start": since_str,
        "iso_week": f"{iso_year}-W{iso_week:02d}",
        "retro_root": str(RETRO_ROOT),
        "suggested_periodic_path": f"periodic/{iso_year}-W{iso_week:02d}-Weekly-Retro.md",
        "sessions": sessions_list,
        "jobs": jobs_summary,
        "audit": audit_stats,
        "git_activity": git_repos,
        "existing_retros": existing_notes,
        "checked_rule_candidates": checked_rules,
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Markdown / Obsidian Retrospective Exporter & Collector")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_exp = sub.add_parser("export-session", help="Export a session from sessions.db to Retrospectives")
    p_exp.add_argument("session_id", help="Session ID (e.g. s_...)")
    p_exp.add_argument("--overwrite", action="store_true", help="Overwrite if note already exists")

    p_col = sub.add_parser("collect", help="Collect sanitized retro digest for daily/weekly synthesis")
    p_col.add_argument("--days", type=int, default=7, help="Lookback window in days (1..90)")
    p_col.add_argument("--limit", type=int, default=30, help="Max sessions/jobs per table")

    sub.add_parser("index", help="Rebuild Retrospectives Index.md")
    sub.add_parser("checked", help="List checked [x] rule candidates from retro notes")

    args = parser.parse_args(argv)
    if args.cmd == "export-session":
        print(json.dumps(export_session_retro(args.session_id, overwrite=args.overwrite), ensure_ascii=False, indent=2))
    elif args.cmd == "collect":
        print(json.dumps(collect_retro_data(days=args.days, limit=args.limit), ensure_ascii=False, indent=2))
    elif args.cmd == "index":
        print(json.dumps({"ok": True, "index_path": str(rebuild_index())}, ensure_ascii=False, indent=2))
    elif args.cmd == "checked":
        items = scan_checked_rule_candidates()
        print(json.dumps({"ok": True, "count": len(items), "items": items}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)
