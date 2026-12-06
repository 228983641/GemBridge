# local-agent-gateway-kit

[![CI](https://github.com/mingzi206-gh/local-agent-gateway-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/mingzi206-gh/local-agent-gateway-kit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mingzi206-gh/local-agent-gateway-kit)](https://github.com/mingzi206-gh/local-agent-gateway-kit/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-3776ab.svg)](requirements.txt)

**English** | [简体中文](README_zh.md)

> A lean, hardened local workspace gateway connecting cloud AI agents (Gemini Web / Gemini Task / Scheduled Tasks) and local coding agents (Antigravity, Claude Code, Codex, Cursor) over **Tailscale Funnel HTTPS** with **allowlisted structured tools (no arbitrary shell endpoint)**, **async `/jobs` polling**, and **atomic SQLite cross-agent handoff**.

No domain purchase required. Two Python runtime dependencies (`starlette`, `uvicorn`). 5-minute setup.

---

## Architecture

![local-agent-gateway-kit Architecture](assets/architecture.svg)

---

## Core Components

- **`gateway/task_gateway.py`**: Loopback-only ASGI gateway with strong 64-hex constant-time Bearer auth, rightmost trusted-proxy IP rate limiting (`10 fails / 5m -> 429` with throttled valid-token recovery & audited `/health` auth checks), workspace path guardrails (blocks `..`, escaping symlinks/junctions, hardlinks, trailing-dot/ADS tricks, `.git` internals, `.env*`/`*.key`/`*secret*`, and root `AGENTS.md`/`ACTIVE_SESSIONS.md`/`CLAUDE.md`), 10 allowlisted tools (`git` with safe `-C`/`--no-pager`, `rg`, `pytest`, `python_check`, `npm_test`, `bun_test`, `go_test`, `cargo_check`, `session_sync`, `wt`) with hardened flag filters & OS/toolchain env allowlist, state-tracked secret redaction, streaming 1 MiB body cap, split sync/async concurrency semaphores, and SQLite WAL `/jobs`.
- **`gateway/task_gateway_ctl.py`**: Cross-platform supervisor with crash stderr logging (`logs/task_gateway_stderr.log`, surfaced automatically by `status`), loopback proxy bypass (`ProxyHandler({})`), Win32 `CREATE_SUSPENDED` + Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) + Named Mutex on Windows, and `fcntl` lock + clean `SIGTERM`/`SIGINT` process-group teardown on Linux/macOS.
- **`gateway/session_sync.py` & `gateway/wt.py`**: Atomic SQLite WAL session store rendering read-only `ACTIVE_SESSIONS.md` plus collision-safe Git worktrees (`wt/<task>` — placed in `<repo>-worktrees/<task>` for multi-repo workspaces or `.worktrees/<task>` with auto `info/exclude` when `repo == workspace_root`).
- **`native/rg_shim.c`**: Native Windows Unicode C `rg.exe` guard with O(1)-RAM head+tail streaming and file-ID self-skip, solving upstream `ripgrep --json` ignoring `--max-columns` (prevents Python `asyncio.StreamReader.readline()` 64 KiB crashes on minified `.json`/`.min.js`/`.jsonl` files across `match`/`context`/`bytes` records).
- **`templates/lsm-config.example.yaml` & `cloudflared.example.yml`**: Optional Track-2 templates if you also pair with `local-shell-mcp` + Cloudflare Tunnel (default-404 `/mcp(/|$)` allowlist ingress, **`protocol: http2`** avoiding QUIC/UDP drops behind proxies/firewalls, and **`mcp_session_idle_timeout_s: 28800`** fixing 3-minute idle disconnects).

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

### 2. Run the Security & E2E Self-Test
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

*(Linux/macOS services: `init.py` also generates ready-to-use `systemd --user` and macOS `launchd` templates under `~/.local-agent-gateway/generated/`.)*

---

## Security Model

1. **Trust boundary = `TASK_GATEWAY_TOKEN`**: Treat the 64-hex Bearer token as equivalent to local developer shell privilege. Because authenticated callers can edit workspace files and invoke project test runners (`pytest`, `npm_test`, `bun_test`, `go_test`, `cargo_check`, `python_check unittest`), a valid token grants code execution as your local OS user. Never commit `gateway.env`, never embed the token in Gemini Skill text, and run `task_gateway_ctl.py rotate-token` immediately if leaked.
2. **Workspace guardrails != multi-tenant sandbox**: The path jail, `.git`/secret exclusions, flag filters, and secret redaction are defense-in-depth guardrails against accidental agent drift and casual exfiltration for *your own trusted agents*. If you need hard isolation against untrusted token holders or untrusted repositories, run the gateway inside a container, VM, or dedicated low-privilege OS user.
3. **Zero-code-execution isolation**: True read-only or no-code-execution isolation requires disabling mutating/test-runner endpoints or executing runners inside an OS-level sandbox/container.

---

## 5 Battle-Tested Pitfalls Already Fixed Here
1. **Control-Plane Isolation**: Never store `.env` or MCP state inside `workspace_root` (or vice versa); `init.py` blocks both directions and enforces locale-safe SID/POSIX ACLs.
2. **Windows Orphan Process Trees & Hidden Crash Logs**: Pure Python + `pythonw.exe` + Win32 Job Object (`CREATE_SUSPENDED`) avoids hidden `.ps1` Defender false positives and leaked port `8787` holders, while `logs/task_gateway_stderr.log` surfaces startup failures immediately via `status`.
3. **`rg --json` 64 KiB Pipe Crash**: `native/rg_shim.c` safely truncates >32 KiB `match`/`context`/`bytes` lines into valid ripgrep JSON in O(1) RAM.
4. **MCP Idle Disconnects & QUIC Drops**: `templates/lsm-config.example.yaml` raises `mcp_session_idle_timeout_s` from `180` to `28800` (8 hours), and `templates/cloudflared.example.yml` pins **`protocol: http2`** over TCP to prevent QUIC/UDP tunnel stalls.
5. **Cloud DLP Prompts & Skill Scanner Quirks**: Keep interactive `@Local Shell Mcp` sessions strictly on read-only MCP tools (recommended split: 21 read-only Always Allow / 26 mutating Always Ask) and reserve `Task-Gateway` for pure-cloud & Scheduled Tasks, using pure-English Skill naming (`local-architect`).

## License
[MIT](LICENSE)
