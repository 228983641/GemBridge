# local-agent-gateway-kit

> Turn your local dev machine into a **hardened, zero-shell-exposure workspace gateway & autonomous retrospective wiki** shared across cloud agents (Gemini Web / Gemini Task / Scheduled Tasks) and local coding agents (Antigravity, Claude Code, Codex, Cursor).

5-minute setup with **zero domain purchase required** (powered by Tailscale Funnel HTTPS + loopback Starlette ASGI + SQLite WAL).

---

## What You Get Out of the Box

| Layer | Component | What It Solves |
| :--- | :--- | :--- |
| **Cloud -> Local Async Gateway** | `gateway/task_gateway.py` + `task_gateway_ctl.py` | Exposes strictly jailed `/v1/files/*`, 11 allowlisted tools (`git`, `rg`, `pytest`, `npm`, `bun`, `go`, `cargo`, etc., **zero arbitrary shell**), and SQLite WAL async `/jobs` polling over Tailscale Funnel HTTPS (`443 -> 127.0.0.1:8787`). |
| **Cross-Agent Atomic Handoff** | `gateway/session_sync.py` + `gateway/wt.py` | Single source of truth in SQLite WAL (`sessions.db`) atomically rendering a read-only `ACTIVE_SESSIONS.md` board + collision-safe isolated Git worktrees (`wt.py`), so you can switch accounts or IDEs with zero context loss. |
| **Autonomous LLM Wiki Retrospectives** | `gateway/retro_export.py` + `/v1/retro/*` | One-way projection into a dedicated Obsidian/Markdown folder (`sessions/`, `periodic/`, `deep-dives/`, auto-maintained `Retrospectives Index.md`). Supports Gemini Scheduled Tasks for weekly deduplicated L1/L2 retrospectives without Rule Drift. |
| **Native 64 KiB `rg` Crash Guard** | `native/rg_shim.c` | Solves upstream `ripgrep --json` ignoring `--max-columns`, preventing Python `asyncio.StreamReader.readline()` 64 KiB crashes on minified `.json`/`.min.js`/`.jsonl` files. |
| **Optional Track-2 Interactive MCP Templates** | `templates/lsm-config.example.yaml`, `cloudflared.example.yml` | Hardened defaults for pairing with `local-shell-mcp` + Cloudflare Tunnel (isolated control plane, default-404 ingress, **8-hour `mcp_session_idle_timeout_s: 28800`** eliminating 3-minute idle disconnects). |

---

## 5-Minute Quickstart

### Prerequisites
- Python 3.11+
- `git` and `ripgrep` (`rg`) on `PATH`
- [Tailscale](https://tailscale.com/) installed & signed in, with **MagicDNS**, **HTTPS Certificates**, and **Funnel** enabled in your Tailscale Admin Console
- *(Optional on Windows)* MinGW-w64 `gcc` to auto-compile `native/rg_shim.c`

### Step 1: Install & Run the Wizard
```bash
git clone https://github.com/mingzi206-gh/local-agent-gateway-kit.git
cd local-agent-gateway-kit
pip install -r requirements.txt

# Interactive wizard (or pass --non-interactive --workspace ... --retro ...)
python init.py
```

`init.py` automatically:
1. Creates an isolated control plane outside your workspace (default `~/.local-agent-gateway`) with tight permissions (`icacls` on Windows / `chmod 600` on POSIX).
2. Generates a 64-hex `TASK_GATEWAY_TOKEN` in `gateway.env` (never printed to stdout; pass `--copy-token` to copy directly to clipboard).
3. Compiles `native/rg_shim.c` -> `bin/rg.exe` (Windows, if `gcc` is available) and installs `.ripgreprc`.
4. Renders personalized, copy-pasteable docs in `~/.local-agent-gateway/generated/`:
   - `local-architect-skill.md` (pure-English Gemini Skill, no raw token embedded)
   - `weekly-retro-prompt.md` (Gemini Scheduled Task weekly/daily L1/L2 retrospective prompts)
   - `AGENTS-snippet.md` (drop-in conventions for your workspace `AGENTS.md`)

### Step 2: Run the Built-In Security & E2E Self-Test
```bash
python verify.py --spawn-temp
```
This spins up an isolated temporary instance and runs **18+ automated checks** (401 unauth, 403 workspace & retro path escapes, non-`.md` refusal, protected index, write/read secret redaction, async `/jobs` roundtrip, and 120 KB single-line `rg_shim` JSON truncation).

### Step 3: Start Service & Enable Tailscale Funnel
```bash
# Start gateway (Windows: pass --install-service to init.py for Task Scheduler autostart)
python gateway/task_gateway_ctl.py run

# In another terminal: bind permanent HTTPS endpoint -> 127.0.0.1:8787
tailscale funnel --bg 8787

# Verify live public HTTPS endpoint
python verify.py --public-url https://YOUR-HOST.YOUR-TAILNET.ts.net
```

### Step 4: Connect Gemini Task / Scheduled Tasks
1. Open Gemini `/customize/skills` and create a pure-English Skill named **`local-architect`** using `~/.local-agent-gateway/generated/local-architect-skill.md`.
2. In your first Gemini Task chat, paste your `TASK_GATEWAY_TOKEN` once (never embed raw tokens in Skill text) and ask Gemini to call `GET /health` and `POST /jobs`.
3. *(Optional)* Create a weekly Gemini Scheduled Task using `~/.local-agent-gateway/generated/weekly-retro-prompt.md`.

---

## Security Model (Built for Public Funnel Exposure)

Because Tailscale Funnel publishes `.ts.net` hostnames to Let's Encrypt Certificate Transparency logs, this kit assumes public scanners will probe your URL within minutes:
- **Strict Loopback Binding**: `task_gateway.py` binds exclusively to `127.0.0.1`.
- **Constant-Time Auth + Brute-Force Throttling**: 64-hex Bearer token (`hmac.compare_digest`) + 10 failures / 5 min -> `429`.
- **Dual Filesystem Jails**: Workspace root and Retrospectives root are resolved via `Path.resolve()` + `relative_to()`, rejecting `..`, escaping symlinks, NTFS/POSIX hardlinks (`st_nlink > 1`), hidden dot-directories, sensitive files (`.env*`, `*.pem`, `*.key`, `*secret*`), and write-protected governance files (`AGENTS.md`, `ACTIVE_SESSIONS.md`, `Retrospectives Index.md`).
- **Zero Arbitrary Shell**: Only 11 structured tools with subcommand & flag allowlists; secrets stripped from subprocess env and redacted from all outputs and retro writes.
- **Personal Vault Isolation**: Never point `TASK_GATEWAY_RETRO_ROOT` at a personal Obsidian vault containing private notes; use a dedicated technical directory only.

---

## Further Reading
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Dual-track topology, three-tier memory design, and 6 real-world engineering pitfalls solved by this kit.
- [docs/LSM_PERMISSIONS_MATRIX.md](docs/LSM_PERMISSIONS_MATRIX.md) — Recommended 21 Always-Allow / 26 Always-Ask split when pairing with `local-shell-mcp`.

## License
[MIT](LICENSE)
