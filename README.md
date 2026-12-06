# GemBridge

![GemBridge Hero Banner](assets/gembridge-hero.png)

[![CI](https://github.com/mingzi206-gh/GemBridge/actions/workflows/ci.yml/badge.svg)](https://github.com/mingzi206-gh/GemBridge/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mingzi206-gh/GemBridge)](https://github.com/mingzi206-gh/GemBridge/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-3776ab.svg)](requirements.txt)

**English** | [简体中文](README_zh.md)

> **Unlock your idle Gemini Web subscription quota on local code repositories.** GemBridge is a lean, hardened **native Remote MCP Server (`/mcp`, OAuth 2.1 PKCE + Bearer)** and **Async REST Gateway (`/v1/*`, `/jobs`)** connecting cloud AI agents (Gemini Web, Claude Web, Gemini Task / Scheduled Tasks) and local coding agents (Antigravity, Claude Code, Codex, Cursor) over **HTTPS** (**Tailscale Funnel** or zero-account **Cloudflare Quick Tunnel**).

No domain purchase required. No third-party MCP server needed. Two Python runtime dependencies (`starlette`, `uvicorn`). Live-verified on Gemini Web.

---

## Architecture

![GemBridge Architecture](assets/architecture.svg)

---

## Core Components

- **`gateway/task_gateway.py`**: Loopback-only ASGI gateway with strong 64-hex constant-time Bearer auth, rightmost trusted-proxy IP rate limiting (`10 fails / 5m -> 429` with throttled valid-token recovery & audited `/health` auth checks), workspace path guardrails (blocks `..`, escaping symlinks/junctions, hardlinks, trailing-dot/ADS tricks, `.git` internals, `.env*`/`*.key`/`*secret*`, and root `AGENTS.md`/`ACTIVE_SESSIONS.md`/`CLAUDE.md`), built-in pure-Python fallback search when `ripgrep` (`rg`) is not installed, magic-byte-verified image reader (`/v1/files/read_image`), safe workspace move/delete (`/v1/files/move`, `/v1/files/delete`), 10 allowlisted tools (`git` with safe `-C`/`--no-pager`, `rg`, `pytest`, `python_check`, `npm_test`, `bun_test`, `go_test`, `cargo_check`, `session_sync`, `wt`), optional opt-in shell mode (`TASK_GATEWAY_ALLOW_SHELL=1`, **OFF by default**), state-tracked secret redaction, streaming 1 MiB body cap, split sync/async concurrency semaphores, and SQLite WAL `/jobs`.
- **`gateway/mcp_server.py`**: Built-in **MCP Streamable HTTP (`/mcp`)** + **OAuth 2.1 (PKCE S256 + RFC 7591 DCR + RFC 9728/8414 metadata)** with zero extra dependencies. Exposes **14 default workspace-jailed MCP tools** (`workspace_spec`, `files_list`, `files_search`, `files_read`, **`files_read_image`** returning native multimodal MCP image content, `files_patch`, `files_write`, **`files_move`**, **`files_delete`**, `exec_tool`, `job_submit`, `job_status`, `job_list`, `job_cancel`) plus an optional 15th **`shell_exec`** tool (and `job_submit(tool="shell")`) ONLY when `TASK_GATEWAY_ALLOW_SHELL=1` is explicitly enabled, with `readOnlyHint` annotations, stateless-tolerant sessions (no `session not found` drops after restarts), and SQLite-persisted hashed tokens auto-revoked whenever `TASK_GATEWAY_TOKEN` rotates.
- **`gateway/task_gateway_ctl.py`**: Cross-platform supervisor with crash stderr logging (`logs/task_gateway_stderr.log`, surfaced automatically by `status`), loopback proxy bypass (`ProxyHandler({})`), Win32 `CREATE_SUSPENDED` + Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) + Named Mutex on Windows, and `fcntl` lock + clean `SIGTERM`/`SIGINT` process-group teardown on Linux/macOS.
- **`gateway/session_sync.py` & `gateway/wt.py`**: Atomic SQLite WAL session store rendering read-only `ACTIVE_SESSIONS.md` plus collision-safe Git worktrees (`wt/<task>` — placed in `<repo>-worktrees/<task>` for multi-repo workspaces or `.worktrees/<task>` with auto `info/exclude` when `repo == workspace_root`).
- **`native/rg_shim.c`**: Native Windows Unicode C `rg.exe` guard with O(1)-RAM head+tail streaming and file-ID self-skip, solving upstream `ripgrep --json` ignoring `--max-columns` (prevents Python `asyncio.StreamReader.readline()` 64 KiB crashes on minified `.json`/`.min.js`/`.jsonl` files across `match`/`context`/`bytes` records).
- **`templates/lsm-config.example.yaml` & `cloudflared.example.yml`**: Optional Track-2 templates if you also pair with `local-shell-mcp` + Cloudflare Tunnel (default-404 `/mcp(/|$)` allowlist ingress, **`protocol: http2`** avoiding QUIC/UDP drops behind proxies/firewalls, and **`mcp_session_idle_timeout_s: 28800`** fixing 3-minute idle disconnects).

---

## 5-Minute Quickstart

### Option A: Let Your AI Agent Install It (Recommended)
Paste this repository URL into **Antigravity / Claude Code / Codex / Cursor** and say:
> *"Install and verify `GemBridge` for me."*

The repo ships an [`AGENTS.md`](AGENTS.md) setup contract and a hard guardrail in `init.py` that automatically makes your agent **ask which code folder (`--workspace`) you want to expose** before configuring anything (never guessing or exposing `GemBridge` itself, `~`, or your desktop).

### Option B: Manual Setup

#### Prerequisites
- **Python 3.11+** (only 2 pip packages: `starlette`, `uvicorn`)
- **HTTPS Tunnel (pick one when connecting cloud agents)**:
  - **Zero-account Quick Trial**: [`cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) — run `cloudflared tunnel --url http://127.0.0.1:8787 --protocol http2` for an instant temporary `https://*.trycloudflare.com` URL with **no signup or login**
  - **Permanent HTTPS (recommended for daily use & scheduled tasks)**: [Tailscale](https://tailscale.com/) — free account, permanent `https://*.ts.net` URL (running `tailscale funnel --bg 8787` prints a one-click web URL to enable Funnel if not enabled yet)
- *(Optional)* `git` (for `git` / `wt` tools), `ripgrep` (`rg` — faster search & `tool="rg"`; `/v1/files/search` automatically falls back to built-in pure-Python search when `rg` is absent), and MinGW-w64 `gcc` on Windows (for optional `native/rg_shim.c`)

#### 1. Clone, Install & Choose Your Target Code Folder
```bash
git clone https://github.com/mingzi206-gh/GemBridge.git
cd GemBridge
pip install -r requirements.txt

# Point --workspace at ONE project folder (e.g. ~/code/my-app) or a multi-project folder (e.g. ~/code)
python init.py --workspace /path/to/your/code
```

`init.py` creates an isolated control plane outside your workspace (`~/.local-agent-gateway`), generates a 64-hex `TASK_GATEWAY_TOKEN` with tight ACL (`icacls` / `chmod 600`), compiles `bin/rg.exe` if `gcc` is present, and renders a ready-to-paste pure-English Gemini Skill at `~/.local-agent-gateway/generated/local-architect-skill.md` (with zero raw token embedded).

*(Tip: To switch target folders later, re-run `python init.py --workspace /path/to/new/code` — your existing token is preserved automatically. Pass `--copy-token` to copy `TASK_GATEWAY_TOKEN` straight to your clipboard, or read it from `~/.local-agent-gateway/gateway.env`.)*

#### 2. Run the Security & E2E Self-Test
```bash
python verify.py --spawn-temp
```

#### 3. Run Service & Expose HTTPS (Quick Trial OR Permanent Funnel)
```bash
# Terminal 1: start gateway in foreground (or pass --install-service to init.py on Windows / use generated systemd/launchd files on Linux/macOS)
python gateway/task_gateway_ctl.py run

# Terminal 2 — Option 1: Zero-account Quick Trial (no login, instant temporary https://*.trycloudflare.com URL)
cloudflared tunnel --url http://127.0.0.1:8787 --protocol http2

# Terminal 2 — Option 2: Permanent HTTPS (recommended once you are happy with the trial)
tailscale funnel --bg 8787

# Verify live public HTTPS endpoint (works with either URL)
python verify.py --public-url https://YOUR-PUBLIC-URL
```
*(Tip: When switching from a temporary `trycloudflare.com` URL to permanent Tailscale Funnel, just re-run `python init.py --workspace /path/to/your/code --public-url https://YOUR-HOST.YOUR-TAILNET.ts.net` to refresh the generated Skill while keeping your existing token.)*

#### 4. Connect Your Cloud AI (Custom MCP Recommended)
- **Option 1 — Custom MCP (Recommended, works right inside normal cloud chat like desktop Antigravity)**:
  1. Add `https://YOUR-PUBLIC-URL/mcp` in your AI client's **Custom MCP** settings (Gemini Web, Claude Web, Cursor, Claude Code, Antigravity, VS Code).
  2. For **OAuth 2.1 clients** (Gemini Web / Claude Web): when the local authorization page opens, paste `TASK_GATEWAY_TOKEN` from `~/.local-agent-gateway/gateway.env` once and click **Approve Access**.
  3. For **Bearer-header MCP clients** (Cursor / Claude Code / Antigravity): pass `Authorization: Bearer <TASK_GATEWAY_TOKEN>`.
  4. Your cloud chat immediately gets **14 native workspace tools** (`files_list`, `files_search`, `files_read`, `files_read_image`, `files_patch`, `files_write`, `files_move`, `files_delete`, `exec_tool`, `job_submit`, `job_status`, `job_list`, `job_cancel`, `workspace_spec`) — including native multimodal vision so Gemini Web can inspect UI screenshots and rendered diagrams directly inside your workspace.
  5. *(Optional Power Mode — Private Personal Machines Only)* Arbitrary shell execution is **OFF by default** (`TASK_GATEWAY_ALLOW_SHELL=0`). If you want full terminal freedom (e.g. `pip`/`npm install`, `ffmpeg`, Docker, custom build scripts) inside your workspace on your own machine, add `TASK_GATEWAY_ALLOW_SHELL=1` to `~/.local-agent-gateway/gateway.env` and restart the gateway to unlock `shell_exec` (`<=30s`) and async `job_submit(tool="shell")` (`<=600s`) — still with workspace-jailed `cwd`, sanitized subprocess env (zero gateway tokens exposed), process-tree timeouts, and secret redaction.
- **Option 2 — Gemini Task / Scheduled Tasks (HTTP REST Skill)**:
  1. Open Gemini `/customize/skills` and create a pure-English Skill named **`local-architect`** using `~/.local-agent-gateway/generated/local-architect-skill.md`.
  2. Copy `TASK_GATEWAY_TOKEN` privately from `~/.local-agent-gateway/gateway.env` (or via `python init.py --workspace ... --copy-token`), paste it once in your first Gemini Task chat (never store it in Skill text), and call `GET /health` + `POST /jobs`.

*(Scope note: by default this gateway only touches files/images and 10 allowlisted dev tools inside your chosen `--workspace` folder — zero arbitrary shell and zero desktop GUI, screen, mouse, or keyboard control.)*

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
