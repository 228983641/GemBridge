# local-agent-gateway-kit

> A lean, hardened local workspace gateway connecting cloud AI agents (Gemini Web / Gemini Task / Scheduled Tasks) and local coding agents (Antigravity, Claude Code, Codex, Cursor) over **Tailscale Funnel HTTPS** with **zero arbitrary shell exposure**, **async `/jobs` polling**, and **atomic SQLite cross-agent handoff**.

No domain purchase required. Two Python runtime dependencies (`starlette`, `uvicorn`). 5-minute setup.

---

## Architecture

```text
Cloud Agents (Gemini Task / Scheduled Tasks)           Local IDEs (Antigravity / Claude Code / Codex)
                    |                                                        |
         Tailscale Funnel HTTPS :443                                    Direct CLI
                    v                                                        v
  +----------------------------------------+            +-----------------------------------------+
  | Task-Gateway (127.0.0.1:8787)          |            | Shared Control Plane (~/.local-agent-   |
  | - 64-hex Bearer + brute-force throttle |            | gateway/, isolated outside workspace)   |
  | - Hard-jailed /v1/files/*              |<---------->| - state/sessions.db (SQLite WAL)        |
  | - 10 allowlisted tools (no raw shell)  |            | - state/task_jobs.db (async queue)      |
  | - Async POST /jobs -> GET /jobs/{id}   |            | - wt.py (isolated Git worktrees)        |
  +-------------------+--------------------+            +--------------------+--------------------+
                      |                                                      |
                      +--------------------------+---------------------------+
                                                 v
                                  Your Hard-Jailed Code Workspace
                                  (+ read-only ACTIVE_SESSIONS.md)
```

---

## Core Components

- **`gateway/task_gateway.py`** — Loopback-only ASGI gateway with 64-hex constant-time Bearer auth, per-IP rate limiting (`10 fails / 5m -> 429`), strict path jail (blocks `..`, escaping symlinks, hardlinks, `.env*`/`*.key`/`*secret*`, and write-protected `AGENTS.md`/`ACTIVE_SESSIONS.md`), 10 allowlisted tools (`git`, `rg`, `pytest`, `python_check`, `npm_test`, `bun_test`, `go_test`, `cargo_check`, `session_sync`, `wt`), response secret redaction, and SQLite WAL async `/jobs`.
- **`gateway/task_gateway_ctl.py`** — Cross-platform supervisor using Win32 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + Named Mutex on Windows (zero orphaned port holders when stopping Scheduled Tasks) and `fcntl` lock + process groups on Linux/macOS.
- **`gateway/session_sync.py` & `gateway/wt.py`** — Atomic SQLite WAL session store rendering read-only `ACTIVE_SESSIONS.md` plus collision-safe Git worktrees (`wt/<task>`) so multiple accounts or IDEs never overwrite each other's state.
- **`native/rg_shim.c`** — Native Windows Unicode C `rg.exe` guard solving upstream `ripgrep --json` ignoring `--max-columns` (prevents Python `asyncio.StreamReader.readline()` 64 KiB crashes on minified `.json`/`.min.js`/`.jsonl` files while preserving valid JSON and exact `line`/`column` offsets).
- **`templates/lsm-config.example.yaml` & `cloudflared.example.yml`** — Optional Track-2 templates if you also pair with `local-shell-mcp` + Cloudflare Tunnel (default-404 allowlist ingress + **`mcp_session_idle_timeout_s: 28800`** fixing 3-minute idle disconnects).

---

## 5-Minute Quickstart

### Prerequisites
- Python 3.11+, `git`, `ripgrep` (`rg`)
- [Tailscale](https://tailscale.com/) signed in with **MagicDNS**, **HTTPS Certificates**, and **Funnel** enabled
- *(Optional on Windows)* MinGW-w64 `gcc` to auto-compile `native/rg_shim.c`

### 1. Clone, Install & Initialize
```bash
git clone https://github.com/mingzi206-gh/local-agent-gateway-kit.git
cd local-agent-gateway-kit
pip install -r requirements.txt

# Interactive wizard (or pass --non-interactive --workspace /path/to/code --funnel-url https://...)
python init.py
```

`init.py` creates an isolated control plane outside your workspace (`~/.local-agent-gateway`), generates a 64-hex `TASK_GATEWAY_TOKEN` with tight ACL (`icacls` / `chmod 600`), compiles `bin/rg.exe` if `gcc` is present, and renders a ready-to-paste pure-English Gemini Skill at `~/.local-agent-gateway/generated/local-architect-skill.md` (with zero raw token embedded).

### 2. Run the 14-Check Security & E2E Self-Test
```bash
python verify.py --spawn-temp
```

### 3. Run Service & Enable Tailscale Funnel
```bash
# Start gateway (Windows: pass --install-service to init.py to register a Task Scheduler job)
python gateway/task_gateway_ctl.py run

# Expose permanent HTTPS endpoint -> 127.0.0.1:8787
tailscale funnel --bg 8787

# Verify live public HTTPS endpoint
python verify.py --public-url https://YOUR-HOST.YOUR-TAILNET.ts.net
```

### 4. Connect Gemini Task / Scheduled Tasks
1. Open Gemini `/customize/skills` and create a pure-English Skill named **`local-architect`** using `~/.local-agent-gateway/generated/local-architect-skill.md`.
2. In your first Gemini Task chat, paste your `TASK_GATEWAY_TOKEN` once (never store it in Skill text) and call `GET /health` + `POST /jobs`.

*(Linux `systemd --user` quick snippet: set `ExecStart=/usr/bin/python3 /path/to/local-agent-gateway-kit/gateway/task_gateway_ctl.py run`, `Restart=on-failure`, `RestartSec=5`.)*

---

## 5 Battle-Tested Pitfalls Already Fixed Here
1. **Control-Plane Isolation**: Never store `.env` or MCP state inside `workspace_root`; `init.py` refuses it by default.
2. **Windows Orphan Process Trees**: Pure Python + `pythonw.exe` + Win32 Job Object avoids both Defender false positives on hidden `.ps1` scripts and leaked child processes holding port `8787`.
3. **`rg --json` 64 KiB Pipe Crash**: `native/rg_shim.c` safely truncates >32 KiB lines into valid ripgrep JSON in <1 ms.
4. **3-Minute MCP Idle Disconnects**: `templates/lsm-config.example.yaml` raises `mcp_session_idle_timeout_s` from `180` to `28800` (8 hours).
5. **Cloud DLP Prompts & Skill Scanner Quirks**: Keep interactive `@Local Shell Mcp` sessions strictly on read-only MCP tools (recommended split: 21 read-only Always Allow / 26 mutating Always Ask) and reserve `Task-Gateway` for pure-cloud & Scheduled Tasks, using pure-English Skill naming (`local-architect`).

## License
[MIT](LICENSE)
