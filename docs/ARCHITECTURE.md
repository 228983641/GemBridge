# Architecture & Battle-Tested Engineering Lessons

## Dual-Track Architecture

`local-agent-gateway-kit` deliberately separates **hot execution state**, **unattended async cloud execution**, **interactive read-only MCP exploration**, and **long-term human-auditable knowledge**:

```text
+------------------------------+          +----------------------------------------+
|  Cloud Agents (Gemini Web /  |          |     Local IDEs / Coding Agents         |
|  Gemini Task / Scheduled)    |          | (Antigravity / Claude Code / Codex)    |
+------+------------------+----+          +--------------------+-------------------+
       |                  |                                    |
       | Track A:         | Track B (Optional):                | Local CLI / Direct
       | Tailscale Funnel | Cloudflare Named Tunnel            |
       | HTTPS :443       | HTTPS :443 (/mcp, /oauth/* only)   |
       v                  v                                    v
+--------------------+  +-----------------------+    +-----------------------------+
| Task-Gateway       |  | local-shell-mcp       |    | Shared Control Plane        |
| 127.0.0.1:8787     |  | 127.0.0.1:8765        |    | (~/.local-agent-gateway/)   |
| - Bearer Token     |  | - OAuth 2.1 + PKCE    |    | - state/sessions.db (WAL)   |
| - 11 Allowlisted   |  | - 8h Idle Timeout     |    | - state/task_jobs.db (WAL)  |
|   Tools (No Shell) |  | - Native C rg Shim    |    | - wt.py (Git Worktrees)     |
| - Async /jobs      |  | - 21 Read AlwaysAllow |    | - retro_export.py           |
| - /v1/retro/*      |  +-----------+-----------+    +--------------+--------------+
+---------+----------+              |                               |
          |                         |                               |
          +------------+------------+                               |
                       |                                            |
                       v                                            v
          +-------------------------+              +-------------------------------+
          | Hard-Jailed Workspace   |              | Dedicated Retrospectives Wiki |
          | (Your Code Repos Only)  |              | (Obsidian-compatible .md +    |
          | + Read-only             |              |  Retrospectives Index.md)     |
          |   ACTIVE_SESSIONS.md    |              | Strictly isolated from        |
          +-------------------------+              | personal vaults               |
                                                   +-------------------------------+
```

## Why Three Separate Memory Layers?

1. **Hot Execution State (`SQLite WAL`: `sessions.db` + `task_jobs.db`)**: Plain Markdown files race and corrupt when multiple agents write concurrently. SQLite WAL provides atomic transactions and sub-millisecond structured queries, then atomically renders read-only `ACTIVE_SESSIONS.md`.
2. **Reflex Rules (`AGENTS.md` + Agent Memory + Skills)**: Kept short and map-like so every new session inherits hard invariants without context bloat.
3. **Long-Term Knowledge / LLM Wiki (`Retrospectives/` + `Retrospectives Index.md`)**: One-way projection of session outcomes, weekly digests, and milestone deep-dives. Readable by every agent via `rg` and by humans in Obsidian with `[[wikilinks]]`, gated by L1 (automated logging) vs L2 (human-ticked `- [x]` rule promotion to prevent Rule Drift).

## 6 Real-World Engineering Pitfalls Solved by This Kit

1. **Control-Plane Isolation vs Workspace RCE**: Keeping gateway configs, `.env`, and MCP state directories *outside* `workspace_root` (under `~/.local-agent-gateway` with tight NTFS ACL / `chmod 600`) prevents any workspace `file_write` from modifying runtime configs or spawning rogue `stdio` servers.
2. **Windows Orphan Process Trees & AV False Positives**: Hidden PowerShell tunnel launchers (`.ps1 -WindowStyle Hidden`) frequently trigger Windows Defender heuristics, and stopping a Scheduled Task without a Win32 Job Object leaves child servers holding ports (`8787`/`8765`). `task_gateway_ctl.py` uses pure Python (`pythonw.exe`) + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + Named Mutex.
3. **`rg --json` Ignoring `--max-columns` (64 KiB Pipe Crash)**: Upstream `ripgrep` intentionally ignores `--max-columns` in `--json` mode. Any minified `.json`/`.min.js`/`.jsonl` line >64 KiB crashes Python `asyncio.StreamReader.readline()`. `native/rg_shim.c` solves this natively in <1 ms by passing normal lines untouched and safely truncating >32 KiB lines while preserving valid JSON and exact `line`/`column` offsets.
4. **Silent 3-Minute MCP Session Eviction**: `local-shell-mcp` defaults `mcp_session_idle_timeout_s` to `180` seconds, terminating idle MCP sessions mid-build and causing `MCP session with server terminated`. Setting `mcp_session_idle_timeout_s: 28800` (8 hours) in `lsm-config.example.yaml` eliminates idle drops.
5. **Cloud Sandbox DLP / Exfiltration Prompts & Skill Scanner Quirks**: Running cloud-sandbox HTTP requests to `*.ts.net` inside a conversation that already has `@Local Shell Mcp` mounted triggers cloud DLP confirmation dialogs. Strict channel separation (interactive chats with MCP stay on MCP; pure cloud / Scheduled Tasks use Tailscale Funnel) plus pure-English Skill naming (`local-architect`, zero raw tokens in Skill text) eliminates both friction and scanner blocks.
6. **Hardened Security Defaults**: Tailscale Funnel URLs are published in Let's Encrypt Certificate Transparency logs within seconds. `task_gateway.py` binds strictly to `127.0.0.1`, enforces constant-time 64-hex Bearer auth + per-IP brute-force rate limiting, blocks path traversal / symlinks / hardlinks / non-`.md` retro writes, strips secrets from subprocess envs and API responses, and exposes zero arbitrary shell endpoints.
