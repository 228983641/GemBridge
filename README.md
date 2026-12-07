# GemBridge

[![PyPI](https://img.shields.io/pypi/v/gembridge)](https://pypi.org/project/gembridge/)
[![CI](https://github.com/mingzi206-gh/GemBridge/actions/workflows/ci.yml/badge.svg)](https://github.com/mingzi206-gh/GemBridge/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mingzi206-gh/GemBridge)](https://github.com/mingzi206-gh/GemBridge/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/mingzi206-gh/GemBridge/blob/main/LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-3776ab.svg)](https://github.com/mingzi206-gh/GemBridge/blob/main/pyproject.toml)

**English** | [简体中文](https://github.com/mingzi206-gh/GemBridge/blob/main/README_zh.md)

GemBridge is a local MCP server (`/mcp`, OAuth 2.1 + Bearer) and async task gateway (`/v1/*`, `/jobs`) that lets cloud AI clients like Gemini Web and Claude Web work directly on your local repositories over HTTPS.

It requires no custom domain, runs with two Python dependencies (`starlette`, `uvicorn`), and includes a loopback-only desktop console for managing workspaces, permissions, checkpoints, and local `stdio` MCP servers.

![GemBridge 20s Demo: uvx launch, live mode switch, MCP Hub, automatic checkpoint diff and rollback](https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/demo.gif)

## What it does

- **Native Remote MCP (`/mcp`)**: Streamable HTTP (`2025-11-25`) with built-in OAuth 2.1 (PKCE S256, Dynamic Client Registration, metadata discovery) and Bearer auth.
- **Local Control Center (`/ui`)**: Loopback-only web console (`http://127.0.0.1:8787/ui`, returns `404` on any proxied request) to change folders, switch permission profiles live, manage mounted directories, inspect background processes, and roll back file edits.
- **Local MCP Hub**: Imports existing local `stdio` MCP servers from Claude Desktop, Claude Code, Cursor, Antigravity, Gemini CLI, and VS Code, with `direct` and 2-tool `catalog` routing so large tool packs stay within cloud model limits.
- **Automatic Snapshots & Guardrails**: Saves pre-mutation file snapshots with diff/rollback, keeps `.env`, `.ssh`, private keys, OS core directories, and `~/.local-agent-gateway` isolated, and redacts secrets from tool output.

## Quickstart

Requires Python 3.11+ and an HTTPS tunnel when connecting cloud clients ([Tailscale Funnel](https://tailscale.com/) for a permanent `*.ts.net` URL, or [cloudflared](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) for an instant no-account `*.trycloudflare.com` URL). `git` and `ripgrep` (`rg`) are optional; text search falls back to Python when `rg` is not installed.

### Run directly

```bash
# Run without installing (recommended)
uvx gembridge up --workspace /path/to/your/code

# Or install via pip / uv tool
pip install gembridge
gembridge up                                            # opens loopback /ui setup on first run
gembridge up --workspace /path/to/your/code             # Power mode (default, 20 tools)
gembridge up --workspace /path/to/your/code --standard  # Standard mode (18 allowlisted tools, no shell)
gembridge up --workspace /path/to/your/code --read-only # Read-only mode (12 read-only tools)
```

`gembridge up` initializes `~/.local-agent-gateway` on first launch, generates a 64-hex `TASK_GATEWAY_TOKEN` with owner-only ACLs, starts the local gateway plus HTTPS tunnel (`--tunnel auto` prefers Tailscale Funnel over `cloudflared`), and prints both your `/mcp` URL and `http://127.0.0.1:8787/ui`.

To run the latest commit directly from GitHub before a PyPI release, use `uvx --from git+https://github.com/mingzi206-gh/GemBridge.git gembridge up --workspace /path/to/your/code`. If you prefer background OS services (Windows Scheduled Task, Linux `systemd`, macOS `launchd`) and generated Gemini Skill templates, clone the repo and run `python init.py --workspace /path/to/your/code` (re-running `init.py` preserves your existing token).

### Or ask your coding agent

Paste this repository URL into Antigravity, Claude Code, Codex, or Cursor and ask it to install and verify `GemBridge`. The included [`AGENTS.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/AGENTS.md) and `init.py` guardrails require the agent to ask which workspace folder you want to expose before configuring anything.

## Connecting clients

1. Copy the HTTPS `/mcp` URL from the terminal output or from `http://127.0.0.1:8787/ui`.
2. Add it as a Custom MCP server in Gemini Web, Claude Web, Cursor, Claude Code, Antigravity, or VS Code.
3. For OAuth 2.1 web clients, paste `TASK_GATEWAY_TOKEN` once on the local authorization page. For Bearer clients, pass `Authorization: Bearer <TASK_GATEWAY_TOKEN>`.

For Gemini Task / Scheduled Tasks over plain HTTP REST, import `~/.local-agent-gateway/generated/local-architect-skill.md` as a skill named `local-architect` and provide your token privately in chat (never inside the skill body).

## Permission profiles & scope

Switch profiles live in `/ui` or via `TASK_GATEWAY_SECURITY_PROFILE` in `gateway.env` without restarting:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/console-overview-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/console-overview-light.png">
  <img alt="GemBridge Local Control Center" src="https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/console-overview-light.png">
</picture>

| Profile | Native MCP tools | Capabilities |
| :--- | :--- | :--- |
| `power` *(default)* | 20 | Full workspace edits, `shell_exec`, persistent dev servers (`proc_manage`), `git`, automatic file checkpoints |
| `standard` | 18 | Workspace edits and allowlisted runners (`git`, `rg`, `pytest`, `ruff`, `mypy`, `npm`, `bun`, `go`, `cargo`), no arbitrary shell |
| `readonly` | 12 | Listing, globbing, search, outlines, file/image reads, and read-only `git` commands only |

- **Extra folders (`@mount`)**: Add additional directories visually in `/ui` or via `TASK_GATEWAY_EXTRA_ROOTS=docs:ro=/path/to/docs;libs:rw=/path/to/libs`, accessible as `@docs/...` and `@libs/...` with per-mount read-only or read-write controls.
- **Whole-drive access (opt-in)**: Disabled by default to prevent accidental full-disk scans. Toggle `TASK_GATEWAY_ALLOW_BROAD_ROOTS` on in `/ui` if you want to mount local drives or select a drive root; the control directory, credential files, and OS system folders (`C:\Windows`, `Program Files`, `/proc`, `/sys`, `/dev`, `/System`) remain isolated.
- **Emergency pause**: Flip **Pause writes** in `/ui` to reject all remote mutations with `423 Locked` immediately.

## Local MCP Hub

GemBridge can aggregate your existing local `stdio` MCP servers behind the same `/mcp` endpoint. Click **Scan local MCPs** in `/ui` to discover servers from installed editors, keep small frequent servers in `Direct` mode, and route large toolkits (Playwright, Sentry, IDA/REA, etc.) into `Catalog` mode (exposing only `mcp_hub_search` and `mcp_hub_call` to the model).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/console-hub-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/console-hub-light.png">
  <img alt="GemBridge Local MCP Hub" src="https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/console-hub-light.png">
</picture>

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/architecture.svg">
  <img alt="GemBridge Architecture" src="https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/architecture.svg">
</picture>

| Path | Role |
| :--- | :--- |
| `gateway/task_gateway.py` | Loopback ASGI server (`127.0.0.1:8787`), REST `/v1/*`, `/jobs`, live `RuntimeConfig` |
| `gateway/mcp_server.py` | Native MCP Streamable HTTP (`/mcp`), SSE tool-change notifications, OAuth 2.1 PKCE/DCR |
| `gateway/mcp_hub.py` | Stdlib `stdio` MCP bridge, client config discovery, `direct`/`catalog` routing, idle reaper |
| `gateway/local_ui.py` | Zero-dep loopback Local Control Center (`/ui`) with strict proxy `404` and CSRF checks |
| `gateway/code_tools.py` & `runtime_extras.py` | File patching (EOL/BOM-preserving), outlines, automatic checkpoints, persistent process pool |
| `gateway/cli.py` & `task_gateway_ctl.py` | `gembridge up` launcher and cross-platform process-tree supervisor |
| `gateway/session_sync.py` & `wt.py` | SQLite WAL cross-agent session handoff (`ACTIVE_SESSIONS.md`) and Git worktree manager |
| `native/rg_shim.c` | Optional Windows C shim capping `rg --json` lines to prevent 64 KiB pipe stalls on minified files |

## Security model

- **Trust boundary**: Treat `TASK_GATEWAY_TOKEN` as local developer shell access. Never commit `gateway.env` or paste the token into reusable prompt/skill files. Rotate immediately with `python gateway/task_gateway_ctl.py rotate-token` if exposed.
- **Guardrails, not a multi-tenant VM**: Path boundaries, sensitive-file exclusions, output redaction, and automatic checkpoints protect against accidental agent drift for your own trusted sessions. For untrusted repositories or untrusted token holders, run inside a container, VM, or dedicated low-privilege OS user.
- **No desktop GUI control**: GemBridge operates only on configured workspace paths, mounted folders, and explicitly added local MCP servers.

## Verification

```bash
python verify.py --spawn-temp
```

Runs 37 end-to-end checks against an isolated temporary instance (auth, rate limiting, path jail, OAuth 2.1 PKCE/DCR, all 3 permission profiles, checkpoints/rollback, persistent processes, loopback `/ui`, and MCP Hub). To check a live public HTTPS endpoint:

```bash
python verify.py --public-url https://YOUR-PUBLIC-URL
```

## License

[MIT](https://github.com/mingzi206-gh/GemBridge/blob/main/LICENSE)
